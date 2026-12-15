//! Closed-world VMP -> VMP dispatch analysis (`SEC_VMP_DISPATCH`,
//! `docs/architecture.md`): given every DEX in the APK and the set
//! of virtualized methods, decide for one pool method reference
//! which protected method each call shape may enter directly.
//!
//! The analysis is deliberately conservative at every boundary it
//! cannot see past:
//!
//! * `exact_owner_vmp_id` is the protected method the reference
//!   owner resolves to by walking its superclass chain. It serves
//!   `invoke-static` / `invoke-direct` / `invoke-super`, whose
//!   target does not depend on the receiver's runtime class.
//! * For `invoke-virtual` / `invoke-interface`, known concrete
//!   receiver classes map to their protected override. A concrete
//!   subclass that overrides with a *non-virtualized* method is
//!   deliberately absent from the map, as is any class the APK
//!   does not contain (dynamic proxies, `DexClassLoader` output):
//!   the runtime inline cache misses and falls back to JNI, which
//!   is always correct.
//! * The monomorphic-final fast path is claimed only when the
//!   owner class or the resolved method is `ACC_FINAL`, so no
//!   unseen subclass can intervene. A merely unobserved override
//!   never earns it.

use std::collections::{BTreeMap, BTreeSet};

use crate::header::NO_INDEX;
use crate::model::DexFile;

const ACC_PUBLIC: u32 = 0x0001;
const ACC_PRIVATE: u32 = 0x0002;
const ACC_PROTECTED: u32 = 0x0004;
const ACC_STATIC: u32 = 0x0008;
const ACC_FINAL: u32 = 0x0010;
const ACC_INTERFACE: u32 = 0x0200;
const ACC_ABSTRACT: u32 = 0x0400;

fn package_of(descriptor: &str) -> &str {
    match descriptor.rfind('/') {
        Some(pos) => &descriptor[..pos],
        None => "",
    }
}

/// One concrete receiver class and the protected method it
/// dispatches to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchEntrySpec {
    pub receiver_descriptor: String,
    pub target_vmp_id: u32,
}

/// Dispatch facts for one pool method reference, before pool
/// indices are assigned at emission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchSliceSpec {
    /// Protected method the reference owner resolves to, if any.
    pub exact_owner_vmp_id: Option<u32>,
    /// Concrete receiver classes with a protected override.
    /// Empty when `is_final_monomorphic` (the runtime never
    /// consults the map on that path).
    pub entries: Vec<DispatchEntrySpec>,
    /// Owner class or resolved method is `ACC_FINAL` and an
    /// exact target exists: virtual/interface calls may enter
    /// `exact_owner_vmp_id` with no receiver-class check.
    pub is_final_monomorphic: bool,
}

#[derive(Debug, Clone, Copy)]
struct MethodInfo {
    access_flags: u32,
}

#[derive(Debug, Clone)]
struct ClassInfo {
    access_flags: u32,
    superclass: Option<String>,
    interfaces: Vec<String>,
    /// Declared methods keyed by (name, proto descriptor).
    methods: BTreeMap<(String, String), MethodInfo>,
}

/// Class hierarchy over all DEX files in the APK plus the
/// virtualized-method registry. Descriptors (`Lcom/example/Foo;`)
/// are the identity throughout, so the same class referenced
/// from several DEX files is one node.
#[derive(Debug, Default)]
pub struct ClosedWorldIndex {
    classes: BTreeMap<String, ClassInfo>,
    /// Direct subtype edges: superclass/interface descriptor to
    /// the classes naming it as superclass or direct interface.
    children: BTreeMap<String, Vec<String>>,
    /// (declaring class, name, proto) -> VMP method id.
    protected: BTreeMap<(String, String, String), u32>,
}

impl ClosedWorldIndex {
    /// Build the hierarchy from every DEX file. Classes defined
    /// more than once keep their first definition.
    pub fn new(dexes: &[&DexFile]) -> Self {
        let mut index = ClosedWorldIndex::default();
        for dex in dexes {
            for (def_index, def) in dex.class_defs.iter().enumerate() {
                let Some(descriptor) = dex.type_descriptor(def.class_idx) else {
                    continue;
                };
                if index.classes.contains_key(descriptor) {
                    continue;
                }
                let superclass = if def.superclass_idx == NO_INDEX {
                    None
                } else {
                    dex.type_descriptor(def.superclass_idx).map(str::to_string)
                };
                let interfaces: Vec<String> = def
                    .interfaces
                    .iter()
                    .filter_map(|&idx| dex.type_descriptor(idx as u32))
                    .map(str::to_string)
                    .collect();
                let mut methods = BTreeMap::new();
                if let Some(Some(data)) = dex.class_data.get(def_index) {
                    for encoded in data
                        .direct_methods
                        .iter()
                        .chain(data.virtual_methods.iter())
                    {
                        let Some(method_id) = dex.methods.get(encoded.method_idx as usize) else {
                            continue;
                        };
                        let Some(name) = dex.string(method_id.name_idx) else {
                            continue;
                        };
                        let Some(proto) = proto_descriptor(dex, method_id.proto_idx as u32) else {
                            continue;
                        };
                        methods.insert(
                            (name.to_string(), proto),
                            MethodInfo {
                                access_flags: encoded.access_flags,
                            },
                        );
                    }
                }
                let descriptor = descriptor.to_string();
                if let Some(super_desc) = &superclass {
                    index
                        .children
                        .entry(super_desc.clone())
                        .or_default()
                        .push(descriptor.clone());
                }
                for iface in &interfaces {
                    index
                        .children
                        .entry(iface.clone())
                        .or_default()
                        .push(descriptor.clone());
                }
                index.classes.insert(
                    descriptor,
                    ClassInfo {
                        access_flags: def.access_flags,
                        superclass,
                        interfaces,
                        methods,
                    },
                );
            }
        }
        index
    }

    /// Record one virtualized method under its declaring class.
    pub fn register_protected(
        &mut self,
        class_descriptor: &str,
        name: &str,
        proto: &str,
        vmp_id: u32,
    ) {
        self.protected
            .entry((
                class_descriptor.to_string(),
                name.to_string(),
                proto.to_string(),
            ))
            .or_insert(vmp_id);
    }

    fn protected_id(&self, declaring: &str, name: &str, proto: &str) -> Option<u32> {
        self.protected
            .get(&(declaring.to_string(), name.to_string(), proto.to_string()))
            .copied()
    }

    /// Nearest declaration of (name, proto) walking the superclass
    /// chain from `start` (inclusive). Returns the declaring
    /// class descriptor and its access flags.
    fn resolve_declared(
        &self,
        start: &str,
        name: &str,
        proto: &str,
    ) -> Option<(String, MethodInfo)> {
        let mut current = Some(start.to_string());
        let mut visited = BTreeSet::new();
        while let Some(descriptor) = current {
            if !visited.insert(descriptor.clone()) {
                return None;
            }
            let info = self.classes.get(&descriptor)?;
            if let Some(method) = info.methods.get(&(name.to_string(), proto.to_string())) {
                return Some((descriptor, *method));
            }
            current = info.superclass.clone();
        }
        None
    }

    /// Interface closure of a class: interfaces named by the
    /// class and its superclasses, plus their superinterfaces.
    fn interface_closure(&self, start: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut stack: Vec<String> = Vec::new();
        let mut current = Some(start.to_string());
        let mut visited = BTreeSet::new();
        while let Some(descriptor) = current {
            if !visited.insert(descriptor.clone()) {
                break;
            }
            let Some(info) = self.classes.get(&descriptor) else {
                break;
            };
            stack.extend(info.interfaces.iter().cloned());
            current = info.superclass.clone();
        }
        while let Some(iface) = stack.pop() {
            if out.insert(iface.clone()) {
                if let Some(info) = self.classes.get(&iface) {
                    stack.extend(info.interfaces.iter().cloned());
                }
            }
        }
        out
    }

    /// The implementation a receiver of exact class `receiver`
    /// dispatches to for (name, proto): nearest class-chain
    /// declaration, else a unique maximally specific interface
    /// default. Abstract, private, and static declarations found
    /// above the receiver do not dispatch virtually and yield
    /// `None` (the caller then omits the receiver, forcing the
    /// JNI fallback).
    fn resolve_for_receiver(
        &self,
        receiver: &str,
        name: &str,
        proto: &str,
    ) -> Option<(String, MethodInfo)> {
        if let Some((declaring, method)) = self.resolve_declared(receiver, name, proto) {
            if method.access_flags & ACC_ABSTRACT != 0 {
                return None;
            }
            if method.access_flags & (ACC_PRIVATE | ACC_STATIC) != 0 && declaring != receiver {
                return None;
            }
            return Some((declaring, method));
        }
        let mut candidates: Vec<(String, MethodInfo)> = Vec::new();
        for iface in self.interface_closure(receiver) {
            if let Some(info) = self.classes.get(&iface) {
                if let Some(method) = info.methods.get(&(name.to_string(), proto.to_string())) {
                    if method.access_flags & ACC_ABSTRACT == 0 {
                        candidates.push((iface, *method));
                    }
                }
            }
        }
        // Keep only maximally specific candidates: a candidate is
        // shadowed when another candidate's interface extends it.
        let maximal: Vec<&(String, MethodInfo)> = candidates
            .iter()
            .filter(|(declaring, _)| {
                !candidates.iter().any(|(other, _)| {
                    other != declaring && self.interface_closure(other).contains(declaring)
                })
            })
            .collect();
        match maximal.as_slice() {
            [only] => Some((*only).clone()),
            _ => None,
        }
    }

    /// Concrete classes in the APK that are subtypes of `owner`
    /// (including `owner` itself when concrete), via the subtype
    /// edge graph. Abstract classes and interfaces never appear
    /// as a receiver's exact class.
    fn concrete_receivers(&self, owner: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        let mut stack = vec![owner.to_string()];
        while let Some(descriptor) = stack.pop() {
            if !visited.insert(descriptor.clone()) {
                continue;
            }
            if let Some(info) = self.classes.get(&descriptor) {
                if info.access_flags & (ACC_ABSTRACT | ACC_INTERFACE) == 0 {
                    out.push(descriptor.clone());
                }
            }
            if let Some(children) = self.children.get(&descriptor) {
                stack.extend(children.iter().cloned());
            }
        }
        out.sort();
        out
    }

    /// Dispatch facts for one pool method reference, or `None`
    /// when no call shape can enter a protected method directly
    /// (the pool entry then carries `dispatch_idx_plus_1 = 0`
    /// and every call takes the JNI path).
    pub fn resolve_dispatch(
        &self,
        owner_descriptor: &str,
        name: &str,
        proto: &str,
    ) -> Option<DispatchSliceSpec> {
        let exact = self.resolve_declared(owner_descriptor, name, proto);
        // A protected method registered under the owner itself
        // resolves exactly even when the owner's class definition
        // is not in the index (registration is by declaring
        // class, so the reference owner is the declaring class).
        let exact_owner_vmp_id = exact
            .as_ref()
            .and_then(|(declaring, _)| self.protected_id(declaring, name, proto))
            .or_else(|| self.protected_id(owner_descriptor, name, proto));
        let owner_final = self
            .classes
            .get(owner_descriptor)
            .is_some_and(|info| info.access_flags & ACC_FINAL != 0);
        let method_final = exact
            .as_ref()
            .is_some_and(|(_, method)| method.access_flags & ACC_FINAL != 0);
        let is_final_monomorphic = exact_owner_vmp_id.is_some() && (owner_final || method_final);
        let pkg_private_owner = exact.as_ref().and_then(|(declaring, method)| {
            ((method.access_flags & (ACC_PUBLIC | ACC_PROTECTED | ACC_PRIVATE)) == 0)
                .then_some(declaring.as_str())
        });

        let mut entries = Vec::new();
        if !is_final_monomorphic {
            for receiver in self.concrete_receivers(owner_descriptor) {
                let Some((declaring, _)) = self.resolve_for_receiver(&receiver, name, proto) else {
                    continue;
                };
                if let Some(base_decl) = pkg_private_owner {
                    if declaring != base_decl && package_of(&declaring) != package_of(base_decl) {
                        // A cross-package subclass method with the same
                        // signature does not override a package-private
                        // base method; omit it so runtime falls back
                        // to JNI rather than misdispatching.
                        continue;
                    }
                }
                // A non-virtualized override is absent on
                // purpose: protected_id misses and the receiver
                // stays out of the map.
                if let Some(vmp_id) = self.protected_id(&declaring, name, proto) {
                    entries.push(DispatchEntrySpec {
                        receiver_descriptor: receiver,
                        target_vmp_id: vmp_id,
                    });
                }
            }
        }
        // Receivers of the exact owner class dispatch to the
        // exact target when it is declared there; make sure that
        // mapping exists even if the owner class definition is
        // absent from the index. Interface owners never appear
        // as a receiver's exact class, so they are skipped.
        if let Some(vmp_id) = exact_owner_vmp_id {
            let owner_is_interface = self
                .classes
                .get(owner_descriptor)
                .is_some_and(|info| info.access_flags & ACC_INTERFACE != 0);
            let declared_at_owner = exact
                .as_ref()
                .is_some_and(|(declaring, _)| declaring == owner_descriptor)
                || self.protected_id(owner_descriptor, name, proto).is_some();
            if !is_final_monomorphic
                && !owner_is_interface
                && declared_at_owner
                && !entries
                    .iter()
                    .any(|e| e.receiver_descriptor == owner_descriptor)
            {
                entries.push(DispatchEntrySpec {
                    receiver_descriptor: owner_descriptor.to_string(),
                    target_vmp_id: vmp_id,
                });
                entries.sort_by(|a, b| a.receiver_descriptor.cmp(&b.receiver_descriptor));
            }
        }
        if exact_owner_vmp_id.is_none() && entries.is_empty() {
            return None;
        }
        Some(DispatchSliceSpec {
            exact_owner_vmp_id,
            entries,
            is_final_monomorphic,
        })
    }
}

fn proto_descriptor(dex: &DexFile, proto_idx: u32) -> Option<String> {
    let proto = dex.protos.get(proto_idx as usize)?;
    let mut out = String::from("(");
    for &param in &proto.parameters {
        out.push_str(dex.type_descriptor(param as u32)?);
    }
    out.push(')');
    out.push_str(dex.type_descriptor(proto.return_type_idx)?);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::DexHeader;
    use crate::model::{ClassData, ClassDef, EncodedMethod, MethodId, ProtoId, StringId, TypeId};

    const PUBLIC: u32 = 0x0001;

    struct ClassSpec {
        descriptor: &'static str,
        access_flags: u32,
        superclass: Option<&'static str>,
        interfaces: Vec<&'static str>,
        /// (name, proto, access_flags)
        methods: Vec<(&'static str, &'static str, u32)>,
    }

    fn class(
        descriptor: &'static str,
        access_flags: u32,
        superclass: Option<&'static str>,
        methods: Vec<(&'static str, &'static str, u32)>,
    ) -> ClassSpec {
        ClassSpec {
            descriptor,
            access_flags,
            superclass,
            interfaces: vec![],
            methods,
        }
    }

    /// Build a DexFile holding exactly the given classes. Proto
    /// descriptors are split into parameter/return types so the
    /// index reconstructs them from the proto table, as with a
    /// parsed DEX.
    fn dex_with(classes: Vec<ClassSpec>) -> DexFile {
        let mut strings: Vec<String> = Vec::new();
        let mut string_idx = |value: &str, strings: &mut Vec<String>| -> u32 {
            if let Some(pos) = strings.iter().position(|s| s == value) {
                return pos as u32;
            }
            strings.push(value.to_string());
            strings.len() as u32 - 1
        };
        let mut types: Vec<String> = Vec::new();
        let mut type_idx =
            |value: &str, strings: &mut Vec<String>, types: &mut Vec<String>| -> u32 {
                string_idx(value, strings);
                if let Some(pos) = types.iter().position(|t| t == value) {
                    return pos as u32;
                }
                types.push(value.to_string());
                types.len() as u32 - 1
            };
        let mut protos: Vec<(Vec<String>, String)> = Vec::new();
        let mut methods: Vec<(u32, u32, u32)> = Vec::new(); // class, proto, name
        let mut class_defs = Vec::new();
        let mut class_data = Vec::new();

        for spec in &classes {
            let class_type = type_idx(spec.descriptor, &mut strings, &mut types);
            let superclass_idx = match spec.superclass {
                Some(super_desc) => type_idx(super_desc, &mut strings, &mut types),
                None => NO_INDEX,
            };
            let interfaces: Vec<u16> = spec
                .interfaces
                .iter()
                .map(|iface| type_idx(iface, &mut strings, &mut types) as u16)
                .collect();
            let mut direct = Vec::new();
            let mut virtual_methods = Vec::new();
            for (name, proto, flags) in &spec.methods {
                let close = proto.find(')').unwrap();
                let params = split_descriptors(&proto[1..close]);
                let ret = &proto[close + 1..];
                for param in &params {
                    type_idx(param, &mut strings, &mut types);
                }
                type_idx(ret, &mut strings, &mut types);
                let proto_key = (params, ret.to_string());
                let proto_pos = match protos.iter().position(|p| *p == proto_key) {
                    Some(pos) => pos,
                    None => {
                        protos.push(proto_key);
                        protos.len() - 1
                    }
                };
                let name_idx = string_idx(name, &mut strings);
                let method_idx = methods.len() as u32;
                methods.push((class_type, proto_pos as u32, name_idx));
                let encoded = EncodedMethod {
                    method_idx,
                    access_flags: *flags,
                    code_off: 0,
                    code: None,
                };
                if flags & ACC_STATIC != 0 || *name == "<init>" {
                    direct.push(encoded);
                } else {
                    virtual_methods.push(encoded);
                }
            }
            class_defs.push(ClassDef {
                class_idx: class_type,
                access_flags: spec.access_flags,
                superclass_idx,
                interfaces_off: 0,
                interfaces,
                source_file_idx: NO_INDEX,
                annotations_off: 0,
                class_data_off: 0,
                static_values_off: 0,
                static_values: None,
            });
            class_data.push(Some(ClassData {
                static_fields: vec![],
                instance_fields: vec![],
                direct_methods: direct,
                virtual_methods,
            }));
        }

        let string_ids: Vec<StringId> = strings
            .iter()
            .map(|value| StringId {
                data_offset: 0,
                utf16_size: value.len() as u32,
                mutf8: value.as_bytes().to_vec(),
                value: value.clone(),
            })
            .collect();
        let type_ids: Vec<TypeId> = types
            .iter()
            .map(|descriptor| TypeId {
                descriptor_idx: strings.iter().position(|s| s == descriptor).unwrap() as u32,
            })
            .collect();
        let proto_ids: Vec<ProtoId> = protos
            .iter()
            .map(|(params, ret)| ProtoId {
                shorty_idx: 0,
                return_type_idx: types.iter().position(|t| t == ret).unwrap() as u32,
                parameters_off: 0,
                parameters: params
                    .iter()
                    .map(|p| types.iter().position(|t| t == p).unwrap() as u16)
                    .collect(),
            })
            .collect();
        let method_ids: Vec<MethodId> = methods
            .iter()
            .map(|&(class_idx, proto_idx, name_idx)| MethodId {
                class_idx: class_idx as u16,
                proto_idx: proto_idx as u16,
                name_idx,
            })
            .collect();
        DexFile::new(
            DexHeader {
                version: 39,
                checksum: 0,
                signature: [0; 20],
                file_size: 0,
                header_size: 0x70,
                endian_tag: 0x1234_5678,
                link_size: 0,
                link_off: 0,
                map_off: 0,
                string_ids_size: 0,
                string_ids_off: 0,
                type_ids_size: 0,
                type_ids_off: 0,
                proto_ids_size: 0,
                proto_ids_off: 0,
                field_ids_size: 0,
                field_ids_off: 0,
                method_ids_size: 0,
                method_ids_off: 0,
                class_defs_size: 0,
                class_defs_off: 0,
                data_size: 0,
                data_off: 0,
            },
            vec![],
            string_ids,
            type_ids,
            proto_ids,
            vec![],
            method_ids,
            class_defs,
            class_data,
            vec![None; classes.len()],
            vec![],
            vec![],
            vec![],
        )
    }

    fn split_descriptors(inner: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = inner;
        while !rest.is_empty() {
            let mut end = 0;
            let bytes = rest.as_bytes();
            while end < bytes.len() && bytes[end] == b'[' {
                end += 1;
            }
            if end < bytes.len() && bytes[end] == b'L' {
                end += rest[end..].find(';').unwrap() + 1;
            } else {
                end += 1;
            }
            out.push(rest[..end].to_string());
            rest = &rest[end..];
        }
        out
    }

    #[test]
    fn final_method_and_static_resolve_exact_monomorphic() {
        let dex = dex_with(vec![class(
            "Lx/Base;",
            PUBLIC,
            Some("Ljava/lang/Object;"),
            vec![
                ("foo", "()I", PUBLIC | ACC_FINAL),
                ("bar", "()I", PUBLIC | ACC_STATIC),
            ],
        )]);
        let mut world = ClosedWorldIndex::new(&[&dex]);
        world.register_protected("Lx/Base;", "foo", "()I", 3);
        world.register_protected("Lx/Base;", "bar", "()I", 4);

        let foo = world.resolve_dispatch("Lx/Base;", "foo", "()I").unwrap();
        assert_eq!(foo.exact_owner_vmp_id, Some(3));
        assert!(foo.is_final_monomorphic);
        assert!(foo.entries.is_empty());

        let bar = world.resolve_dispatch("Lx/Base;", "bar", "()I").unwrap();
        assert_eq!(bar.exact_owner_vmp_id, Some(4));

        // A reference through a subclass still resolves exactly
        // for the final method (no override can intervene).
        let dex2 = dex_with(vec![class("Lx/Sub;", PUBLIC, Some("Lx/Base;"), vec![])]);
        let mut world = ClosedWorldIndex::new(&[&dex, &dex2]);
        world.register_protected("Lx/Base;", "foo", "()I", 3);
        let via_sub = world.resolve_dispatch("Lx/Sub;", "foo", "()I").unwrap();
        assert_eq!(via_sub.exact_owner_vmp_id, Some(3));
        assert!(via_sub.is_final_monomorphic);
    }

    #[test]
    fn virtualized_override_mapped_plain_override_absent() {
        let dex = dex_with(vec![
            class(
                "Lx/Base;",
                PUBLIC,
                Some("Ljava/lang/Object;"),
                vec![("m", "()I", PUBLIC)],
            ),
            class(
                "Lx/SubVirt;",
                PUBLIC,
                Some("Lx/Base;"),
                vec![("m", "()I", PUBLIC)],
            ),
            class(
                "Lx/SubPlain;",
                PUBLIC,
                Some("Lx/Base;"),
                vec![("m", "()I", PUBLIC)],
            ),
            class("Lx/SubInherit;", PUBLIC, Some("Lx/Base;"), vec![]),
        ]);
        let mut world = ClosedWorldIndex::new(&[&dex]);
        world.register_protected("Lx/Base;", "m", "()I", 10);
        world.register_protected("Lx/SubVirt;", "m", "()I", 11);

        let slice = world.resolve_dispatch("Lx/Base;", "m", "()I").unwrap();
        assert_eq!(slice.exact_owner_vmp_id, Some(10));
        assert!(!slice.is_final_monomorphic);
        let mapped: BTreeMap<&str, u32> = slice
            .entries
            .iter()
            .map(|e| (e.receiver_descriptor.as_str(), e.target_vmp_id))
            .collect();
        assert_eq!(mapped.get("Lx/Base;"), Some(&10));
        assert_eq!(mapped.get("Lx/SubVirt;"), Some(&11));
        assert_eq!(mapped.get("Lx/SubInherit;"), Some(&10));
        // The non-virtualized override must stay absent so the
        // runtime falls back to JNI for SubPlain receivers.
        assert!(!mapped.contains_key("Lx/SubPlain;"));
    }

    #[test]
    fn interface_owner_maps_only_virtualized_implementations() {
        let mut iface = class(
            "Lx/I;",
            PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
            Some("Ljava/lang/Object;"),
            vec![("work", "()I", PUBLIC | ACC_ABSTRACT)],
        );
        iface.interfaces = vec![];
        let mut impl_a = class(
            "Lx/ImplA;",
            PUBLIC,
            Some("Ljava/lang/Object;"),
            vec![("work", "()I", PUBLIC)],
        );
        impl_a.interfaces = vec!["Lx/I;"];
        let mut impl_b = class(
            "Lx/ImplB;",
            PUBLIC,
            Some("Ljava/lang/Object;"),
            vec![("work", "()I", PUBLIC)],
        );
        impl_b.interfaces = vec!["Lx/I;"];
        let dex = dex_with(vec![iface, impl_a, impl_b]);
        let mut world = ClosedWorldIndex::new(&[&dex]);
        world.register_protected("Lx/ImplA;", "work", "()I", 7);

        let slice = world.resolve_dispatch("Lx/I;", "work", "()I").unwrap();
        assert_eq!(slice.exact_owner_vmp_id, None);
        assert!(!slice.is_final_monomorphic);
        assert_eq!(
            slice.entries,
            vec![DispatchEntrySpec {
                receiver_descriptor: "Lx/ImplA;".to_string(),
                target_vmp_id: 7,
            }]
        );
    }

    #[test]
    fn cross_package_package_private_not_overridden_by_other_package_subclass() {
        let dex = dex_with(vec![
            class(
                "La/Base;",
                PUBLIC,
                Some("Ljava/lang/Object;"),
                vec![("m", "()I", 0)], // package-private
            ),
            class(
                "La/SamePkgSub;",
                PUBLIC,
                Some("La/Base;"),
                vec![("m", "()I", PUBLIC)],
            ),
            class(
                "Lb/OtherPkgSub;",
                PUBLIC,
                Some("La/Base;"),
                vec![("m", "()I", PUBLIC)],
            ),
            class("Lb/OtherPkgInherit;", PUBLIC, Some("La/Base;"), vec![]),
        ]);
        let mut world = ClosedWorldIndex::new(&[&dex]);
        world.register_protected("La/Base;", "m", "()I", 1);
        world.register_protected("La/SamePkgSub;", "m", "()I", 2);
        world.register_protected("Lb/OtherPkgSub;", "m", "()I", 3);

        let slice = world.resolve_dispatch("La/Base;", "m", "()I").unwrap();
        let mapped: BTreeMap<&str, u32> = slice
            .entries
            .iter()
            .map(|e| (e.receiver_descriptor.as_str(), e.target_vmp_id))
            .collect();
        assert_eq!(mapped.get("La/Base;"), Some(&1));
        assert_eq!(mapped.get("La/SamePkgSub;"), Some(&2));
        assert_eq!(mapped.get("Lb/OtherPkgInherit;"), Some(&1));
        assert!(!mapped.contains_key("Lb/OtherPkgSub;"));
    }

    #[test]
    fn unprotected_target_has_no_slice() {
        let dex = dex_with(vec![class(
            "Lx/Base;",
            PUBLIC,
            Some("Ljava/lang/Object;"),
            vec![("m", "()I", PUBLIC)],
        )]);
        let world = ClosedWorldIndex::new(&[&dex]);
        assert!(world.resolve_dispatch("Lx/Base;", "m", "()I").is_none());
        assert!(world
            .resolve_dispatch("Ljava/lang/String;", "length", "()I")
            .is_none());
    }
}
