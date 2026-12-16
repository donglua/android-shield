use super::*;

/// Run the full protection pipeline over `input` APK bytes and
/// return the signed output plus its report.
/// Resolve a manifest class name (`android:name` form: fully
/// qualified, `.Relative`, or bare) to a DEX type descriptor.
pub(super) fn manifest_class_descriptor(package: Option<&str>, name: &str) -> String {
    let qualified = if let Some(rest) = name.strip_prefix('.') {
        match package {
            Some(package) => format!("{package}.{rest}"),
            None => rest.to_string(),
        }
    } else if name.contains('.') {
        name.to_string()
    } else {
        match package {
            Some(package) => format!("{package}.{name}"),
            None => name.to_string(),
        }
    };
    format!("L{};", qualified.replace('.', "/"))
}

/// Startup exemption for `dexEncrypt`: extraction removes
/// secondary DEX files from the APK, and the injected provider
/// only decrypts them when it is instantiated. The system
/// creates the `AppComponentFactory` and the `Application`
/// subclass *before* any provider runs, and class loading /
/// verification of those classes touches far more than the
/// superclass chain: field and method-signature types,
/// annotations, inner classes, and types referenced from
/// `<init>`/`<clinit>`/`attachBaseContext` code. (`onCreate`
/// runs after content providers are installed, so the
/// decrypting provider has already restored extracted DEX
/// files by then; it is not a startup edge. A provider tying
/// the decryptor at `initOrder == i32::MAX` is the exception:
/// it may install first, so its `attachInfo`/`onCreate` are
/// startup edges.)
/// Every DEX defining a class in that transitive startup
/// reference closure is exempted (stays in the APK in
/// plaintext, with a warning) while the remaining secondary
/// DEX files are still encrypted. The closure is bounded
/// (depth and total-class caps); exceeding a cap exempts every
/// secondary DEX rather than guessing, which the zero-
/// encryption guard then refuses. A startup class defined in
/// no DEX at all is still a hard error. Declared providers are
/// instantiated after the injected highest-`initOrder`
/// provider, so secondary-DEX providers only earn a warning —
/// except one declaring `initOrder >= i32::MAX`, which ties
/// with the decryptor and gets the same closure exemption.
/// Known gap: classes reached only reflectively (e.g.
/// `Class.forName` in `attachBaseContext`) are invisible to
/// static closure scanning.
pub(super) fn check_dex_encrypt_startup_classes(
    manifest: &shield_apk::axml::ManifestInfo,
    workspace: &ApkWorkspace,
    dex_names: &[String],
    warnings: &mut Vec<String>,
) -> Result<(Vec<ExemptedDex>, Vec<String>), PipelineError> {
    use shield_dex::model::EncodedValue;
    use shield_dex::opcode::{index_operands, scan, IndexKind};

    const MAX_CLOSURE_DEPTH: usize = 6;
    const MAX_CLOSURE_CLASSES: usize = 8192;

    let mut dexes: Vec<(String, DexFile)> = Vec::new();
    // descriptor -> (dex position, class_def position)
    let mut defined: std::collections::HashMap<String, (usize, usize)> =
        std::collections::HashMap::new();
    for name in dex_names {
        let entry = workspace
            .entry(name)
            .ok_or_else(|| message(format!("{name}: missing DEX entry in workspace")))?;
        let dex = DexFile::parse(&entry.data)
            .map_err(|e| message(format!("{name}: cannot parse DEX: {e}")))?;
        for (position, class_def) in dex.class_defs.iter().enumerate() {
            if let Some(descriptor) = dex.type_descriptor(class_def.class_idx) {
                defined
                    .entry(descriptor.to_string())
                    .or_insert((dexes.len(), position));
            }
        }
        dexes.push((name.clone(), dex));
    }

    fn normalize(descriptor: &str) -> Option<String> {
        let inner = descriptor.trim_start_matches('[');
        inner.starts_with('L').then(|| inner.to_string())
    }
    fn push_type(dex: &DexFile, type_idx: u32, out: &mut Vec<String>) {
        if let Some(descriptor) = dex.type_descriptor(type_idx) {
            if let Some(normalized) = normalize(descriptor) {
                out.push(normalized);
            }
        }
    }
    fn push_proto(dex: &DexFile, proto_idx: u32, out: &mut Vec<String>) {
        if let Some(proto) = dex.protos.get(proto_idx as usize) {
            push_type(dex, proto.return_type_idx, out);
            for parameter in &proto.parameters {
                push_type(dex, u32::from(*parameter), out);
            }
        }
    }
    fn push_field(dex: &DexFile, field_idx: u32, out: &mut Vec<String>) {
        if let Some(field) = dex.fields.get(field_idx as usize) {
            push_type(dex, u32::from(field.class_idx), out);
            push_type(dex, u32::from(field.type_idx), out);
        }
    }
    fn push_method(dex: &DexFile, method_idx: u32, out: &mut Vec<String>) {
        if let Some(method) = dex.methods.get(method_idx as usize) {
            push_type(dex, u32::from(method.class_idx), out);
            push_proto(dex, u32::from(method.proto_idx), out);
        }
    }
    // Initialization edges from code operands: only the
    // declaring class of an accessed field/invoked method is
    // loaded and initialized by the access itself. The field
    // type and method prototype types are verification
    // references, not initialization edges; treating them as
    // initialization let the closure fan out through every
    // signature type of every touched class.
    fn push_field_declaring(dex: &DexFile, field_idx: u32, out: &mut Vec<String>) {
        if let Some(field) = dex.fields.get(field_idx as usize) {
            push_type(dex, u32::from(field.class_idx), out);
        }
    }
    fn push_method_declaring(dex: &DexFile, method_idx: u32, out: &mut Vec<String>) {
        if let Some(method) = dex.methods.get(method_idx as usize) {
            push_type(dex, u32::from(method.class_idx), out);
        }
    }
    fn push_value(dex: &DexFile, value: &EncodedValue, out: &mut Vec<String>) {
        match value {
            EncodedValue::Type(idx) => push_type(dex, *idx, out),
            EncodedValue::Field(idx) | EncodedValue::Enum(idx) => push_field(dex, *idx, out),
            EncodedValue::Method(idx) => push_method(dex, *idx, out),
            EncodedValue::MethodType(idx) => push_proto(dex, *idx, out),
            EncodedValue::Array(values) => {
                for value in values {
                    push_value(dex, value, out);
                }
            }
            EncodedValue::Annotation(annotation) => {
                push_type(dex, annotation.type_idx, out);
                for (_, value) in &annotation.elements {
                    push_value(dex, value, out);
                }
            }
            _ => {}
        }
    }

    // Direct references of one defined class. `seed` classes
    // (Application/factory/early provider) also contribute code
    // references from startup methods; closure classes only
    // from `<init>`/`<clinit>`, which bounds fan-out.
    // Layered edges: hierarchy (superclass/interfaces),
    // verification references (fields, signatures, annotations,
    // inner classes), and initialization code references
    // (startup method bodies). Verification-reached classes only
    // expand their hierarchy as verification; initialization-
    // reached classes expand every edge, and their hierarchy
    // inherits initialization reach (superclass <clinit> runs
    // before the subclass initializes). BootClassPath types (java/javax/
    // android/dalvik) are a black hole only when not defined in
    // the APK; androidx/kotlin defined in a DEX always track.
    let references = |descriptor: &str,
                      seed: bool,
                      provider_seed: bool|
     -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut hierarchy: Vec<String> = Vec::new();
        let mut out: Vec<String> = Vec::new();
        let mut init_code: Vec<String> = Vec::new();
        let Some(&(dex_position, class_position)) = defined.get(descriptor) else {
            return (hierarchy, out, init_code);
        };
        let dex = &dexes[dex_position].1;
        let class_def = &dex.class_defs[class_position];
        if class_def.superclass_idx != u32::MAX {
            push_type(dex, class_def.superclass_idx, &mut hierarchy);
        }
        for interface in &class_def.interfaces {
            push_type(dex, u32::from(*interface), &mut hierarchy);
        }
        // Verification references (static values, field and
        // method signatures, annotations, inner classes) are
        // only expanded for seed classes: the system verifies
        // the seed class itself before the decryptor runs.
        // Expanding them for every initialization-reached
        // class exempted every DEX holding any signature type
        // of any touched class (zero-encryption on real apps
        // where libraries and business code share DEX files).
        if seed {
            if let Some(values) = &class_def.static_values {
                for value in values {
                    push_value(dex, value, &mut out);
                }
            }
        }
        if let Some(Some(data)) = dex.class_data.get(class_position) {
            if seed {
                for field in data.static_fields.iter().chain(&data.instance_fields) {
                    push_field(dex, field.field_idx, &mut out);
                }
            }
            for method in data.direct_methods.iter().chain(&data.virtual_methods) {
                if seed {
                    push_method(dex, method.method_idx, &mut out);
                }
                let name = dex
                    .methods
                    .get(method.method_idx as usize)
                    .and_then(|id| dex.string(id.name_idx))
                    .unwrap_or_default();
                let startup_code = matches!(name, "<init>" | "<clinit>")
                    || (seed
                        && (matches!(name, "attachBaseContext")
                            || name.starts_with("instantiate")
                            // Only a provider tying the decryptor
                            // runs attachInfo/onCreate before
                            // extracted DEX files are restored;
                            // Application.onCreate runs after
                            // providers and stays excluded.
                            || (provider_seed
                                && matches!(name, "attachInfo" | "onCreate"))));
                if startup_code {
                    if let Some(code) = &method.code {
                        for handler in &code.handlers {
                            for (type_idx, _) in &handler.pairs {
                                // Exception types are verification
                                // references, not initialization.
                                push_type(dex, *type_idx, &mut out);
                            }
                        }
                        if let Ok(instructions) = scan(&code.insns) {
                            for instruction in instructions {
                                if let Ok(operands) = index_operands(&code.insns, instruction.pc) {
                                    for (kind, index) in operands {
                                        match kind {
                                            IndexKind::Type => {
                                                push_type(dex, index, &mut init_code)
                                            }
                                            IndexKind::Field => {
                                                push_field_declaring(dex, index, &mut init_code);
                                                push_field(dex, index, &mut out);
                                            }
                                            IndexKind::Method => {
                                                push_method_declaring(dex, index, &mut init_code);
                                                push_method(dex, index, &mut out);
                                            }
                                            IndexKind::Proto => push_proto(dex, index, &mut out),
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if seed {
            if let Some(Some(directory)) = dex.annotations.get(class_position) {
                let mut sets: Vec<&shield_dex::model::AnnotationSet> = Vec::new();
                if let Some(set) = &directory.class_annotations {
                    sets.push(set);
                }
                sets.extend(directory.field_annotations.iter().map(|(_, set)| set));
                sets.extend(directory.method_annotations.iter().map(|(_, set)| set));
                for (_, parameter_sets) in &directory.parameter_annotations {
                    sets.extend(parameter_sets.iter().flatten());
                }
                for set in sets {
                    for item in &set.entries {
                        push_type(dex, item.annotation.type_idx, &mut out);
                        for (_, value) in &item.annotation.elements {
                            push_value(dex, value, &mut out);
                        }
                    }
                }
            }
        }
        // Inner classes and the enclosing class load together
        // (seed classes only, like other verification edges).
        if seed {
            let base = descriptor.trim_end_matches(';');
            for candidate in defined.keys() {
                if candidate.starts_with(&format!("{base}$"))
                    || base.starts_with(&format!("{}$", candidate.trim_end_matches(';')))
                {
                    out.push(candidate.clone());
                }
            }
        }
        for list in [&mut hierarchy, &mut out, &mut init_code] {
            list.sort();
            list.dedup();
            list.retain(|reference| {
                defined.contains_key(reference)
                    || !["Ljava/", "Ljavax/", "Landroid/", "Ldalvik/"]
                        .iter()
                        .any(|prefix| reference.starts_with(prefix))
            });
        }
        (hierarchy, out, init_code)
    };

    let package = manifest.package.as_deref();
    let mut exempted: Vec<ExemptedDex> = Vec::new();
    fn exempt_dex(
        exempted: &mut Vec<ExemptedDex>,
        dex_entry: &str,
        reason: String,
        path: &str,
        warnings: &mut Vec<String>,
    ) {
        if dex_entry == "classes.dex" {
            return;
        }
        if let Some(existing) = exempted.iter_mut().find(|e| e.dex_entry == dex_entry) {
            if !existing.reason.contains(&reason) {
                existing.reason.push_str("; ");
                existing.reason.push_str(&reason);
            }
            return;
        }
        warnings.push(format!(
            "dexEncrypt: {dex_entry} is exempted from extraction and stays \
             in the APK in plaintext ({reason}); the system instantiates \
             startup classes before the decrypting provider runs"
        ));
        exempted.push(ExemptedDex {
            dex_entry: dex_entry.to_string(),
            reason,
            path: path.to_string(),
        });
    }

    // Exempt every DEX defining a class in the bounded,
    // layered startup reference closure of `descriptor`.
    // Breadth-first so the recorded causal path is shortest.
    let mut truncated_frontier: Vec<String> = Vec::new();
    let exempt_closure = |descriptor: &str,
                          role: &str,
                          class_name: &str,
                          provider_seed: bool,
                          exempted: &mut Vec<ExemptedDex>,
                          warnings: &mut Vec<String>,
                          frontier: &mut Vec<String>| {
        // (descriptor, depth, reached-via-initialization, path)
        let mut queue: std::collections::VecDeque<(String, usize, bool, String)> =
            std::collections::VecDeque::new();
        queue.push_back((descriptor.to_string(), 0, true, descriptor.to_string()));
        // descriptor -> expanded with initialization edges
        let mut expanded: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        let mut capped = false;
        while let Some((current, depth, init_reached, path)) = queue.pop_front() {
            if expanded
                .get(&current)
                .is_some_and(|was_init| *was_init || !init_reached)
            {
                continue;
            }
            expanded.insert(current.clone(), init_reached);
            if expanded.len() >= MAX_CLOSURE_CLASSES {
                capped = true;
                frontier.push(current.clone());
                frontier.extend(queue.iter().map(|(d, _, _, _)| d.clone()));
                break;
            }
            if let Some(&(dex_position, _)) = defined.get(&current) {
                let dex_entry = dexes[dex_position].0.clone();
                let reason = if current == descriptor {
                    format!("defines manifest {role} class {class_name}")
                } else {
                    format!(
                        "defines {current}, in the startup reference closure of \
                         manifest {role} class {class_name}"
                    )
                };
                exempt_dex(
                    exempted,
                    &dex_entry,
                    reason,
                    &format!("{path} ({dex_entry})"),
                    warnings,
                );
            }
            let (hierarchy, verification, init_code) =
                references(&current, depth == 0, provider_seed && depth == 0);
            if depth >= MAX_CLOSURE_DEPTH {
                if !hierarchy.is_empty()
                    || (init_reached && (!verification.is_empty() || !init_code.is_empty()))
                {
                    frontier.push(current.clone());
                }
                continue;
            }
            // Hierarchy edges inherit initialization reach:
            // initializing a class initializes its superclass
            // chain first (and, conservatively, its
            // interfaces), so a parent reached this way runs
            // its <clinit> before the decrypting provider and
            // its initialization code references must expand.
            // A merely verified class only loads its hierarchy.
            let mut edges: Vec<(String, bool)> = hierarchy
                .into_iter()
                .map(|reference| (reference, init_reached))
                .collect();
            if init_reached {
                edges.extend(verification.into_iter().map(|reference| (reference, false)));
                edges.extend(init_code.into_iter().map(|reference| (reference, true)));
            }
            for (reference, via_init) in edges {
                if defined.contains_key(&reference) {
                    queue.push_back((
                        reference.clone(),
                        depth + 1,
                        via_init,
                        format!("{path} -> {reference}"),
                    ));
                }
            }
        }
        if capped {
            warnings.push(format!(
                "dexEncrypt: startup reference closure of {role} class \
                 {class_name} exceeded {MAX_CLOSURE_CLASSES} classes; \
                 exempting every secondary DEX instead of guessing"
            ));
            for name in dex_names {
                exempt_dex(
                    exempted,
                    name,
                    format!("startup closure cap exceeded for {role} class {class_name}"),
                    descriptor,
                    warnings,
                );
            }
        } else {
            warnings.push(format!(
                "dexEncrypt: startup reference closure of {role} class \
                 {class_name} covers {} defined classes (depth <= \
                 {MAX_CLOSURE_DEPTH})",
                expanded.len()
            ));
        }
    };

    let startup = [
        ("Application", manifest.application_name.as_deref()),
        (
            "AppComponentFactory",
            manifest.app_component_factory.as_deref(),
        ),
    ];
    for (role, class_name) in startup {
        let Some(class_name) = class_name else {
            continue;
        };
        let descriptor = manifest_class_descriptor(package, class_name);
        if descriptor.starts_with("Landroid/") || descriptor.starts_with("Ljava/") {
            continue;
        }
        if !defined.contains_key(&descriptor) {
            return Err(message(format!(
                "dexEncrypt: manifest {role} class {class_name} is not \
                 defined in any DEX of the APK; the protected APK would \
                 fail to launch with ClassNotFoundException"
            )));
        }
        exempt_closure(
            &descriptor,
            role,
            class_name,
            false,
            &mut exempted,
            warnings,
            &mut truncated_frontier,
        );
    }
    for provider in &manifest.providers {
        let descriptor = manifest_class_descriptor(package, &provider.name);
        let Some(&(dex_position, _)) = defined.get(&descriptor) else {
            continue;
        };
        let dex_entry = dexes[dex_position].0.clone();
        if provider.init_order.is_some_and(|order| order == i32::MAX) {
            exempt_closure(
                &descriptor,
                "provider",
                &provider.name,
                true,
                &mut exempted,
                warnings,
                &mut truncated_frontier,
            );
        } else if dex_entry != "classes.dex" && !exempted.iter().any(|e| e.dex_entry == dex_entry) {
            warnings.push(format!(
                "dexEncrypt: declared provider {} is defined in \
                 {dex_entry}; it is instantiated after the decrypting \
                 provider, but verify startup order on device",
                provider.name
            ));
        }
    }
    exempted.sort_by(|a, b| a.dex_entry.cmp(&b.dex_entry));
    truncated_frontier.sort();
    truncated_frontier.dedup();
    Ok((exempted, truncated_frontier))
}
