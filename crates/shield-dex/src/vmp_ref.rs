//! Host-side reference executor for emitted VMP bytecode.
//!
//! The device interpreter is C++ (`runtime-native`); this Rust
//! executor exists so Dalvik -> IR -> wire equivalence can be
//! regression-tested on the host without JNI. It executes the
//! emitted `SEC_VMP_METHODS` bytes (after opcode un-permutation)
//! with Java arithmetic semantics, over a small object heap
//! ([`RefWorld`]): instance/static fields, arrays, all five
//! invoke kinds (virtual/interface/direct/super/static, including
//! `/range` forms, which lower to the same IR), strings, and
//! exception routing through the emitted try table.
//!
//! Boundary of the simulation, stated explicitly so equivalence
//! results are not over-read:
//!
//! - Classes defined in the fixture DEX execute their real
//!   lowered+emitted bytecode, including `<init>`/`<clinit>`
//!   (lowered for the reference executor only; production
//!   eligibility still skips them). Virtual/interface dispatch
//!   walks the DEX class hierarchy.
//! - A small, enumerated set of JDK classes is simulated in Rust:
//!   `Object`, `String`, `StringBuilder`, the primitive wrappers
//!   (`valueOf`/`xxxValue`, `Float`/`Double` bit conversions),
//!   `Class.getSimpleName`/`getName`, `Throwable` message storage,
//!   and the exception hierarchy for catch matching. Any other
//!   JDK method returns [`RefError::UnsupportedMethod`] instead
//!   of being approximated.
//! - `const-string` yields the interned canonical object,
//!   mirroring the device interpreter's intern cache, so string
//!   identity (`==` against a literal or an `intern()` result)
//!   matches ART.
//! - `monitor-enter`/`monitor-exit` execute as no-ops in the
//!   single-threaded reference heap (null receiver still faults
//!   with NPE, matching the device interpreter).

use std::collections::{HashMap, HashSet};
use std::fmt;

use shield_core::shld::perm::OpcodePermutation;

use crate::model::{DexFile, EncodedValue};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RefValue {
    Void,
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Null,
    /// Heap handle in a [`RefWorld`] (0 is never used; null is
    /// [`RefValue::Null`]).
    Obj(u64),
}

impl RefValue {
    fn raw(self) -> u64 {
        match self {
            RefValue::I32(v) => v as i64 as u64,
            RefValue::I64(v) => v as u64,
            RefValue::F32(v) => v.to_bits() as u64,
            RefValue::F64(v) => v.to_bits(),
            RefValue::Obj(h) => h,
            _ => 0,
        }
    }
    fn is_wide(self) -> bool {
        matches!(self, RefValue::I64(_) | RefValue::F64(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefError {
    Unsupported(u8),
    /// A JDK (or otherwise unregistered) method/field outside the
    /// simulated set; named so the boundary is visible in failures.
    UnsupportedMethod(String),
    Truncated,
    BadPc(usize),
    BadRegister(u8),
    DivByZero,
    /// An exception propagated out of the entry method; payload is
    /// the exception class descriptor.
    Thrown(String),
    StepLimit,
    NoReturn,
    BadSection(&'static str),
}

impl fmt::Display for RefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for RefError {}

/// Internal control flow: a Java exception in flight (heap handle)
/// versus a reference-executor failure.
enum Flow {
    Thrown(u64),
    Err(RefError),
}
impl From<RefError> for Flow {
    fn from(e: RefError) -> Self {
        Flow::Err(e)
    }
}
type FResult<T> = Result<T, Flow>;

fn u32_at(b: &[u8], off: usize) -> Result<u32, RefError> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or(RefError::Truncated)
}
fn u16_at(b: &[u8], off: usize) -> Result<u16, RefError> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
        .ok_or(RefError::Truncated)
}

#[derive(Debug, Clone)]
enum HeapObj {
    Instance {
        class: String,
        fields: HashMap<(String, String, String), u64>,
    },
    Str(String),
    Builder(String),
    Array {
        elem: String,
        elems: Vec<u64>,
    },
    ClassObj(String),
}

impl HeapObj {
    fn class_descriptor(&self) -> String {
        match self {
            HeapObj::Instance { class, .. } => class.clone(),
            HeapObj::Str(_) => "Ljava/lang/String;".into(),
            HeapObj::Builder(_) => "Ljava/lang/StringBuilder;".into(),
            HeapObj::Array { elem, .. } => format!("[{elem}"),
            HeapObj::ClassObj(_) => "Ljava/lang/Class;".into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ClassInfo {
    superclass: Option<String>,
    interfaces: Vec<String>,
    /// `(name, descriptor)` of declared fields, static and instance.
    fields: Vec<(String, String)>,
}

/// Superclass/interface facts for the simulated JDK classes.
/// Only the hierarchy needed for dispatch, `instanceof`, and catch
/// matching is modeled; method bodies live in `simulate`.
fn jdk_class_info(desc: &str) -> Option<ClassInfo> {
    let (superclass, interfaces): (Option<&str>, &[&str]) = match desc {
        "Ljava/lang/Object;" => (None, &[]),
        "Ljava/lang/String;" => (
            Some("Ljava/lang/Object;"),
            &[
                "Ljava/lang/CharSequence;",
                "Ljava/lang/Comparable;",
                "Ljava/io/Serializable;",
            ],
        ),
        "Ljava/lang/StringBuilder;" => (
            Some("Ljava/lang/Object;"),
            &["Ljava/lang/CharSequence;", "Ljava/io/Serializable;"],
        ),
        "Ljava/lang/Number;" => (Some("Ljava/lang/Object;"), &["Ljava/io/Serializable;"]),
        "Ljava/lang/Integer;"
        | "Ljava/lang/Long;"
        | "Ljava/lang/Float;"
        | "Ljava/lang/Double;"
        | "Ljava/lang/Byte;"
        | "Ljava/lang/Short;" => (
            Some("Ljava/lang/Number;"),
            &["Ljava/lang/Comparable;", "Ljava/io/Serializable;"],
        ),
        "Ljava/lang/Boolean;" | "Ljava/lang/Character;" => (
            Some("Ljava/lang/Object;"),
            &["Ljava/lang/Comparable;", "Ljava/io/Serializable;"],
        ),
        "Ljava/lang/Class;" => (Some("Ljava/lang/Object;"), &["Ljava/io/Serializable;"]),
        "Ljava/lang/Throwable;" => (Some("Ljava/lang/Object;"), &["Ljava/io/Serializable;"]),
        "Ljava/lang/Exception;" | "Ljava/lang/Error;" => (Some("Ljava/lang/Throwable;"), &[]),
        "Ljava/lang/RuntimeException;" => (Some("Ljava/lang/Exception;"), &[]),
        "Ljava/lang/ArithmeticException;"
        | "Ljava/lang/NullPointerException;"
        | "Ljava/lang/ClassCastException;"
        | "Ljava/lang/NegativeArraySizeException;"
        | "Ljava/lang/ArrayStoreException;"
        | "Ljava/lang/IllegalArgumentException;"
        | "Ljava/lang/IllegalStateException;"
        | "Ljava/lang/UnsupportedOperationException;" => {
            (Some("Ljava/lang/RuntimeException;"), &[])
        }
        "Ljava/lang/IndexOutOfBoundsException;" => (Some("Ljava/lang/RuntimeException;"), &[]),
        "Ljava/lang/ArrayIndexOutOfBoundsException;"
        | "Ljava/lang/StringIndexOutOfBoundsException;" => {
            (Some("Ljava/lang/IndexOutOfBoundsException;"), &[])
        }
        "Ljava/lang/StackOverflowError;" => (Some("Ljava/lang/Error;"), &[]),
        "Ljava/lang/CharSequence;"
        | "Ljava/lang/Comparable;"
        | "Ljava/lang/Cloneable;"
        | "Ljava/io/Serializable;"
        | "Ljava/lang/Iterable;" => (Some("Ljava/lang/Object;"), &[]),
        "Ljava/util/Collection;" => (Some("Ljava/lang/Object;"), &["Ljava/lang/Iterable;"]),
        "Ljava/util/List;" => (Some("Ljava/lang/Object;"), &["Ljava/util/Collection;"]),
        _ => return None,
    };
    Some(ClassInfo {
        superclass: superclass.map(str::to_string),
        interfaces: interfaces.iter().map(|s| s.to_string()).collect(),
        fields: Vec::new(),
    })
}

/// Split a method descriptor `(params)return` into parameter
/// descriptors and the return descriptor.
fn split_descriptor(desc: &str) -> (Vec<String>, String) {
    let mut params = Vec::new();
    let bytes = desc.as_bytes();
    let mut i = 1; // skip '('
    while i < bytes.len() && bytes[i] != b')' {
        let start = i;
        while i < bytes.len() && bytes[i] == b'[' {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'L' {
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
        }
        i += 1;
        params.push(desc[start..i.min(desc.len())].to_string());
    }
    (params, desc.get(i + 1..).unwrap_or("V").to_string())
}

fn is_wide_desc(desc: &str) -> bool {
    desc == "J" || desc == "D"
}

/// The reference world: emitted sections plus heap, statics, and
/// the class/method registry used for dispatch.
pub struct RefWorld {
    methods_section: Vec<u8>,
    pools_section: Vec<u8>,
    perm: OpcodePermutation,
    classes: HashMap<String, ClassInfo>,
    /// `(owner, name, descriptor)` -> emitted method id.
    methods: HashMap<(String, String, String), usize>,
    heap: Vec<HeapObj>,
    statics: HashMap<(String, String, String), u64>,
    initialized: HashSet<String>,
    /// Interned string content -> canonical heap handle.
    interned: HashMap<String, u64>,
    steps: u64,
    depth: usize,
}

impl RefWorld {
    pub fn new(methods_section: &[u8], pools_section: &[u8], perm: &OpcodePermutation) -> Self {
        RefWorld {
            methods_section: methods_section.to_vec(),
            pools_section: pools_section.to_vec(),
            perm: perm.clone(),
            classes: HashMap::new(),
            methods: HashMap::new(),
            heap: Vec::new(),
            statics: HashMap::new(),
            initialized: HashSet::new(),
            interned: HashMap::new(),
            steps: 0,
            depth: 0,
        }
    }

    /// Build a world over a parsed DEX: class hierarchy, declared
    /// fields, and `static_values` initializers come from the DEX;
    /// `index` maps emitted method ids (position in the slice) to
    /// `(owner, name, descriptor)` for invoke dispatch.
    pub fn from_dex(
        dex: &DexFile,
        methods_section: &[u8],
        pools_section: &[u8],
        perm: &OpcodePermutation,
        index: &[(String, String, String)],
    ) -> Self {
        let mut world = RefWorld::new(methods_section, pools_section, perm);
        for (id, key) in index.iter().enumerate() {
            world.methods.insert(key.clone(), id);
        }
        for (ci, class_def) in dex.class_defs.iter().enumerate() {
            let Some(desc) = dex.type_descriptor(class_def.class_idx) else {
                continue;
            };
            let desc = desc.to_string();
            let superclass = if class_def.superclass_idx == crate::header::NO_INDEX {
                None
            } else {
                dex.type_descriptor(class_def.superclass_idx)
                    .map(str::to_string)
            };
            let interfaces = class_def
                .interfaces
                .iter()
                .filter_map(|&t| dex.type_descriptor(t as u32).map(str::to_string))
                .collect();
            let mut fields = Vec::new();
            if let Some(data) = &dex.class_data[ci] {
                for encoded in data.static_fields.iter().chain(&data.instance_fields) {
                    if let Some(f) = dex.fields.get(encoded.field_idx as usize) {
                        if let (Some(name), Some(fdesc)) = (
                            dex.string(f.name_idx),
                            dex.type_descriptor(f.type_idx as u32),
                        ) {
                            fields.push((name.to_string(), fdesc.to_string()));
                        }
                    }
                }
                // static_values are the pre-<clinit> initial values.
                if let Some(values) = &class_def.static_values {
                    for (encoded, value) in data.static_fields.iter().zip(values.iter()) {
                        let Some(f) = dex.fields.get(encoded.field_idx as usize) else {
                            continue;
                        };
                        let (Some(name), Some(fdesc)) = (
                            dex.string(f.name_idx),
                            dex.type_descriptor(f.type_idx as u32),
                        ) else {
                            continue;
                        };
                        let raw = match value {
                            EncodedValue::Byte(v) => *v as i64 as u64,
                            EncodedValue::Short(v) => *v as i64 as u64,
                            EncodedValue::Char(v) => *v as u64,
                            EncodedValue::Int(v) => *v as i64 as u64,
                            EncodedValue::Long(v) => *v as u64,
                            EncodedValue::Float(bits) => *bits as u64,
                            EncodedValue::Double(bits) => *bits,
                            EncodedValue::Boolean(v) => u64::from(*v),
                            EncodedValue::String(idx) => dex
                                .string(*idx)
                                .map(|s| {
                                    let s = s.to_string();
                                    world.intern_string(&s)
                                })
                                .unwrap_or(0),
                            EncodedValue::Type(idx) => dex
                                .type_descriptor(*idx)
                                .map(|d| world.alloc(HeapObj::ClassObj(d.to_string())))
                                .unwrap_or(0),
                            _ => 0,
                        };
                        world
                            .statics
                            .insert((desc.clone(), name.to_string(), fdesc.to_string()), raw);
                    }
                }
            }
            world.classes.insert(
                desc,
                ClassInfo {
                    superclass,
                    interfaces,
                    fields,
                },
            );
        }
        world
    }

    fn intern_string(&mut self, value: &str) -> u64 {
        if let Some(&handle) = self.interned.get(value) {
            return handle;
        }
        let handle = self.alloc(HeapObj::Str(value.to_string()));
        self.interned.insert(value.to_string(), handle);
        handle
    }

    fn alloc(&mut self, obj: HeapObj) -> u64 {
        self.heap.push(obj);
        self.heap.len() as u64
    }

    fn obj(&self, handle: u64) -> Option<&HeapObj> {
        if handle == 0 {
            None
        } else {
            self.heap.get((handle - 1) as usize)
        }
    }
    fn obj_mut(&mut self, handle: u64) -> Option<&mut HeapObj> {
        if handle == 0 {
            None
        } else {
            self.heap.get_mut((handle - 1) as usize)
        }
    }

    /// Allocate a string argument for a test entry point.
    pub fn alloc_string(&mut self, s: &str) -> RefValue {
        RefValue::Obj(self.alloc(HeapObj::Str(s.to_string())))
    }

    /// Allocate an array argument; `elem` is the element descriptor.
    pub fn alloc_array(&mut self, elem: &str, values: &[RefValue]) -> RefValue {
        let elems = values.iter().map(|v| v.raw()).collect();
        RefValue::Obj(self.alloc(HeapObj::Array {
            elem: elem.to_string(),
            elems,
        }))
    }

    /// Allocate an instance and run its no-arg `<init>` if the
    /// class is registered (fixture classes); JDK classes get a
    /// bare instance.
    pub fn construct(&mut self, class: &str) -> Result<RefValue, RefError> {
        self.steps = 0;
        let handle = self.new_instance(class).map_err(flow_to_error(self))?;
        if let Some(&id) = self
            .methods
            .get(&(class.to_string(), "<init>".into(), "()V".into()))
        {
            self.exec_frame(id, &[handle])
                .map_err(flow_to_error(self))?;
        }
        Ok(RefValue::Obj(handle))
    }

    /// Canonical rendering for assertions: strings by content,
    /// arrays element-wise, instances by class and sorted fields.
    pub fn render(&self, value: &RefValue) -> String {
        match value {
            RefValue::Void => "void".into(),
            RefValue::I32(v) => v.to_string(),
            RefValue::I64(v) => v.to_string(),
            RefValue::F32(v) => v.to_string(),
            RefValue::F64(v) => v.to_string(),
            RefValue::Null => "null".into(),
            RefValue::Obj(h) => self.render_handle(*h, 0),
        }
    }

    fn render_handle(&self, handle: u64, depth: usize) -> String {
        if handle == 0 || depth > 4 {
            return "null".into();
        }
        match self.obj(handle) {
            None => format!("<bad handle {handle}>"),
            Some(HeapObj::Str(s)) => s.clone(),
            Some(HeapObj::Builder(s)) => s.clone(),
            Some(HeapObj::ClassObj(d)) => format!("class {d}"),
            Some(HeapObj::Array { elem, elems }) => {
                let parts: Vec<String> = elems
                    .iter()
                    .map(|&e| self.render_elem(elem, e, depth))
                    .collect();
                format!("[{}]", parts.join(", "))
            }
            Some(HeapObj::Instance { class, fields }) => {
                let mut entries: Vec<_> = fields.iter().collect();
                entries.sort();
                let parts: Vec<String> = entries
                    .iter()
                    .map(|((_, name, desc), &v)| {
                        format!("{name}={}", self.render_elem(desc, v, depth))
                    })
                    .collect();
                format!("{class}{{{}}}", parts.join(", "))
            }
        }
    }

    fn render_elem(&self, desc: &str, raw: u64, depth: usize) -> String {
        match desc {
            "Z" => (raw & 1 != 0).to_string(),
            "B" => (raw as i8).to_string(),
            "C" => char::from_u32(raw as u32)
                .map(|c| c.to_string())
                .unwrap_or_else(|| (raw as u16).to_string()),
            "S" => (raw as i16).to_string(),
            "I" => (raw as i32).to_string(),
            "J" => (raw as i64).to_string(),
            "F" => f32::from_bits(raw as u32).to_string(),
            "D" => f64::from_bits(raw).to_string(),
            _ => self.render_handle(raw, depth + 1),
        }
    }

    /// Render a static field's current value (side-effect checks).
    pub fn render_static(&self, owner: &str, name: &str, desc: &str) -> String {
        let raw = self
            .statics
            .get(&(owner.to_string(), name.to_string(), desc.to_string()))
            .copied()
            .unwrap_or(0);
        self.render_elem(desc, raw, 0)
    }

    /// Execute emitted method `method_id` as an entry point.
    pub fn execute(&mut self, method_id: usize, args: &[RefValue]) -> Result<RefValue, RefError> {
        self.steps = 0;
        let mut slots = Vec::new();
        for arg in args {
            slots.push(arg.raw());
            if arg.is_wide() {
                slots.push(0);
            }
        }
        let (raw, ret_op) = self
            .exec_frame(method_id, &slots)
            .map_err(flow_to_error(self))?;
        Ok(match ret_op {
            0x10 => RefValue::Void,
            0x12 => RefValue::I64(raw as i64),
            0x13 => {
                if raw == 0 {
                    RefValue::Null
                } else {
                    RefValue::Obj(raw)
                }
            }
            _ => RefValue::I32(raw as i32),
        })
    }

    /// Call a registered method by owner/name/descriptor. For
    /// instance methods the receiver is `args[0]`.
    pub fn call_named(
        &mut self,
        owner: &str,
        name: &str,
        desc: &str,
        args: &[RefValue],
    ) -> Result<RefValue, RefError> {
        let id = *self
            .methods
            .get(&(owner.to_string(), name.to_string(), desc.to_string()))
            .ok_or_else(|| {
                RefError::UnsupportedMethod(format!("{owner}->{name}{desc} not registered"))
            })?;
        self.steps = 0;
        if let Err(flow) = self.ensure_init(owner) {
            return Err(flow_to_error(self)(flow));
        }
        let mut slots = Vec::new();
        for arg in args {
            slots.push(arg.raw());
            if arg.is_wide() {
                slots.push(0);
            }
        }
        let (raw, ret_op) = self.exec_frame(id, &slots).map_err(flow_to_error(self))?;
        Ok(match ret_op {
            0x10 => RefValue::Void,
            0x12 => RefValue::I64(raw as i64),
            0x13 => {
                if raw == 0 {
                    RefValue::Null
                } else {
                    RefValue::Obj(raw)
                }
            }
            _ => RefValue::I32(raw as i32),
        })
    }
}

fn flow_to_error(world: &RefWorld) -> impl Fn(Flow) -> RefError + '_ {
    move |flow| match flow {
        Flow::Err(e) => e,
        Flow::Thrown(handle) => RefError::Thrown(
            world
                .obj(handle)
                .map(|o| o.class_descriptor())
                .unwrap_or_else(|| "<unknown>".into()),
        ),
    }
}

impl RefWorld {
    // ---- SEC_VMP_POOLS accessors (§7.2 layout) ----

    fn pool_string(&self, idx: u32) -> Option<String> {
        let pools = &self.pools_section;
        let string_tbl_off = u32_at(pools, 16).ok()? as usize;
        let str_blob_off = u32_at(pools, 40).ok()? as usize;
        let rel = u32_at(pools, string_tbl_off + idx as usize * 8).ok()? as usize;
        let len = u32_at(pools, string_tbl_off + idx as usize * 8 + 4).ok()? as usize;
        let bytes = pools.get(str_blob_off + rel..str_blob_off + rel + len)?;
        crate::mutf8::decode_mutf8(bytes).ok()
    }

    fn pool_type_desc(&self, type_idx: u32) -> Option<String> {
        let pools = &self.pools_section;
        let type_count = u32_at(pools, 4).ok()?;
        if type_idx >= type_count {
            return None;
        }
        let type_tbl_off = u32_at(pools, 20).ok()? as usize;
        let desc_str_idx = u32_at(pools, type_tbl_off + type_idx as usize * 8).ok()?;
        self.pool_string(desc_str_idx)
    }

    /// `(owner, name, descriptor, kind_code)`
    fn pool_field(&self, field_idx: u32) -> Option<(String, String, String, u8)> {
        let pools = &self.pools_section;
        let field_tbl_off = u32_at(pools, 24).ok()? as usize;
        let e = field_tbl_off + field_idx as usize * 16;
        let owner_type = u32_at(pools, e).ok()?;
        let name_idx = u32_at(pools, e + 4).ok()?;
        let desc_idx = u32_at(pools, e + 8).ok()?;
        let kind = *pools.get(e + 14)?;
        Some((
            self.pool_type_desc(owner_type)?,
            self.pool_string(name_idx)?,
            self.pool_string(desc_idx)?,
            kind,
        ))
    }

    /// `(owner, name, descriptor, param_kind_codes, ret_kind_code)`
    fn pool_method(&self, method_idx: u32) -> Option<(String, String, String, Vec<u8>, u8)> {
        let pools = &self.pools_section;
        let method_tbl_off = u32_at(pools, 28).ok()? as usize;
        let param_kinds_off = u32_at(pools, 32).ok()? as usize;
        let e = method_tbl_off + method_idx as usize * 24;
        let owner_type = u32_at(pools, e).ok()?;
        let name_idx = u32_at(pools, e + 4).ok()?;
        let desc_idx = u32_at(pools, e + 8).ok()?;
        let param_rel = u32_at(pools, e + 12).ok()? as usize;
        let ret_kind = *pools.get(e + 18)?;
        let argc = *pools.get(e + 19)? as usize;
        let params = pools
            .get(param_kinds_off + param_rel..param_kinds_off + param_rel + argc)?
            .to_vec();
        Some((
            self.pool_type_desc(owner_type)?,
            self.pool_string(name_idx)?,
            self.pool_string(desc_idx)?,
            params,
            ret_kind,
        ))
    }

    // ---- hierarchy ----

    fn class_info(&self, desc: &str) -> Option<ClassInfo> {
        self.classes
            .get(desc)
            .cloned()
            .or_else(|| jdk_class_info(desc))
    }

    /// Superclass chain starting at `desc` itself (inclusive).
    fn class_chain(&self, desc: &str) -> Vec<String> {
        let mut chain = Vec::new();
        let mut cur = Some(desc.to_string());
        while let Some(c) = cur {
            if chain.contains(&c) {
                break;
            }
            cur = self.class_info(&c).and_then(|info| info.superclass);
            chain.push(c);
        }
        chain
    }

    /// All interfaces implemented by `desc` or its superclasses,
    /// transitively.
    fn all_interfaces(&self, desc: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut queue: Vec<String> = Vec::new();
        for class in self.class_chain(desc) {
            if let Some(info) = self.class_info(&class) {
                queue.extend(info.interfaces);
            }
        }
        while let Some(iface) = queue.pop() {
            if out.contains(&iface) {
                continue;
            }
            if let Some(info) = self.class_info(&iface) {
                queue.extend(info.interfaces);
            }
            out.push(iface);
        }
        out
    }

    fn is_subtype(&self, sub: &str, sup: &str) -> bool {
        if sub == sup {
            return true;
        }
        if sup == "Ljava/lang/Object;" {
            return sub.starts_with('L') || sub.starts_with('[');
        }
        if let (Some(sub_elem), Some(sup_elem)) = (sub.strip_prefix('['), sup.strip_prefix('[')) {
            // Primitive element arrays are invariant; reference
            // element arrays are covariant.
            if sub_elem.len() == 1 || sup_elem.len() == 1 {
                return sub_elem == sup_elem;
            }
            return self.is_subtype(sub_elem, sup_elem);
        }
        if sub.starts_with('[') {
            return matches!(sup, "Ljava/lang/Cloneable;" | "Ljava/io/Serializable;");
        }
        if !sub.starts_with('L') || !sup.starts_with('L') {
            return false;
        }
        self.class_chain(sub).iter().any(|c| c == sup)
            || self.all_interfaces(sub).iter().any(|i| i == sup)
    }

    fn handle_is_subtype(&self, handle: u64, sup: &str) -> bool {
        match self.obj(handle) {
            None => false,
            Some(obj) => self.is_subtype(&obj.class_descriptor(), sup),
        }
    }

    /// Declaring class of a field, walking the hierarchy from
    /// `start`; falls back to `start` for simulated JDK fields.
    fn field_owner(&self, start: &str, name: &str, desc: &str) -> String {
        for class in self.class_chain(start) {
            if let Some(info) = self.class_info(&class) {
                if info.fields.iter().any(|(n, d)| n == name && d == desc) {
                    return class;
                }
            }
        }
        for iface in self.all_interfaces(start) {
            if let Some(info) = self.class_info(&iface) {
                if info.fields.iter().any(|(n, d)| n == name && d == desc) {
                    return iface;
                }
            }
        }
        start.to_string()
    }

    // ---- class initialization & allocation ----

    fn ensure_init(&mut self, class: &str) -> FResult<()> {
        if !self.classes.contains_key(class) || self.initialized.contains(class) {
            return Ok(());
        }
        if let Some(sup) = self.class_info(class).and_then(|i| i.superclass) {
            self.ensure_init(&sup)?;
        }
        self.initialized.insert(class.to_string());
        if let Some(&id) = self
            .methods
            .get(&(class.to_string(), "<clinit>".into(), "()V".into()))
        {
            self.exec_frame(id, &[])?;
        }
        Ok(())
    }

    fn new_instance(&mut self, class: &str) -> FResult<u64> {
        self.ensure_init(class)?;
        Ok(match class {
            "Ljava/lang/String;" => self.alloc(HeapObj::Str(String::new())),
            "Ljava/lang/StringBuilder;" => self.alloc(HeapObj::Builder(String::new())),
            _ => self.alloc(HeapObj::Instance {
                class: class.to_string(),
                fields: HashMap::new(),
            }),
        })
    }

    fn new_exception(&mut self, class: &str) -> u64 {
        self.alloc(HeapObj::Instance {
            class: class.to_string(),
            fields: HashMap::new(),
        })
    }

    fn fault(&mut self, class: &str) -> Flow {
        Flow::Thrown(self.new_exception(class))
    }

    // ---- invoke dispatch ----

    /// Resolve and run one invoke. `kind` is the canonical opcode
    /// (0x64 virtual, 0x65 direct, 0x66 static, 0x67 interface,
    /// 0x68 super). `receiver` is 0 for static; `params` holds one
    /// raw value per parameter (wide values in a single slot).
    fn invoke(
        &mut self,
        kind: u8,
        owner: &str,
        name: &str,
        desc: &str,
        receiver: u64,
        params: &[u64],
    ) -> FResult<u64> {
        let is_static = kind == 0x66;
        if !is_static && receiver == 0 {
            return Err(self.fault("Ljava/lang/NullPointerException;"));
        }
        if is_static {
            self.ensure_init(owner)?;
        }
        let receiver_class = if receiver != 0 {
            self.obj(receiver).map(|o| o.class_descriptor())
        } else {
            None
        };
        // Candidate classes in dispatch order.
        let candidates: Vec<String> = match kind {
            0x64 | 0x67 => {
                let rc = receiver_class.clone().unwrap_or_else(|| owner.to_string());
                let mut v = self.class_chain(&rc);
                if kind == 0x67 {
                    v.extend(self.all_interfaces(&rc));
                }
                v
            }
            0x68 => self.class_chain(owner),
            _ => vec![owner.to_string()],
        };
        for class in &candidates {
            if let Some(&id) =
                self.methods
                    .get(&(class.clone(), name.to_string(), desc.to_string()))
            {
                let (param_descs, _) = split_descriptor(desc);
                let mut slots = Vec::new();
                if !is_static {
                    slots.push(receiver);
                }
                for (i, pd) in param_descs.iter().enumerate() {
                    slots.push(params.get(i).copied().unwrap_or(0));
                    if is_wide_desc(pd) {
                        slots.push(0);
                    }
                }
                let (raw, _) = self.exec_frame(id, &slots)?;
                return Ok(raw);
            }
        }
        // Simulated JDK method: try the receiver's class, then the
        // referenced owner.
        let mut sim_owners: Vec<String> = Vec::new();
        if let Some(rc) = &receiver_class {
            sim_owners.push(rc.clone());
        }
        if !sim_owners.iter().any(|o| o == owner) {
            sim_owners.push(owner.to_string());
        }
        for sim_owner in &sim_owners {
            if let Some(result) = self.simulate(sim_owner, name, desc, receiver, params) {
                return result;
            }
        }
        Err(
            RefError::UnsupportedMethod(format!("{owner}->{name}{desc} (invoke kind {kind:#x})"))
                .into(),
        )
    }

    /// The enumerated JDK simulation. Returns `None` when the
    /// method is outside the simulated set.
    fn simulate(
        &mut self,
        owner: &str,
        name: &str,
        desc: &str,
        receiver: u64,
        params: &[u64],
    ) -> Option<FResult<u64>> {
        let (param_descs, _) = split_descriptor(desc);
        let arg = |i: usize| params.get(i).copied().unwrap_or(0);
        let string_arg = |world: &Self, i: usize| -> Option<String> {
            match world.obj(arg(i)) {
                Some(HeapObj::Str(s)) => Some(s.clone()),
                _ => None,
            }
        };
        let result: Option<FResult<u64>> = (|| {
            Some(match (owner, name, desc) {
                ("Ljava/lang/Object;", "<init>", "()V") => Ok(0),
                ("Ljava/lang/Object;", "equals", "(Ljava/lang/Object;)Z") => {
                    Ok(u64::from(receiver == arg(0)))
                }
                ("Ljava/lang/Object;", "hashCode", "()I") => Ok(receiver),
                ("Ljava/lang/String;", "<init>", "()V") => {
                    if let Some(HeapObj::Str(s)) = self.obj_mut(receiver) {
                        s.clear();
                    }
                    Ok(0)
                }
                ("Ljava/lang/String;", "<init>", "(Ljava/lang/String;)V") => {
                    let value = string_arg(self, 0).unwrap_or_default();
                    if let Some(HeapObj::Str(s)) = self.obj_mut(receiver) {
                        *s = value;
                    }
                    Ok(0)
                }
                ("Ljava/lang/String;", "length", "()I") => {
                    let s =
                        string_arg(self, usize::MAX).unwrap_or_else(|| match self.obj(receiver) {
                            Some(HeapObj::Str(s)) => s.clone(),
                            _ => String::new(),
                        });
                    Ok(s.encode_utf16().count() as u64)
                }
                ("Ljava/lang/String;", "isEmpty", "()Z") => Ok(u64::from(
                    matches!(self.obj(receiver), Some(HeapObj::Str(s)) if s.is_empty()),
                )),
                ("Ljava/lang/String;", "charAt", "(I)C") => {
                    let s = match self.obj(receiver) {
                        Some(HeapObj::Str(s)) => s.clone(),
                        _ => String::new(),
                    };
                    let units: Vec<u16> = s.encode_utf16().collect();
                    match units.get(arg(0) as i32 as usize) {
                        Some(&u) => Ok(u as u64),
                        None => Err(self.fault("Ljava/lang/StringIndexOutOfBoundsException;")),
                    }
                }
                ("Ljava/lang/String;", "substring", "(II)Ljava/lang/String;")
                | ("Ljava/lang/String;", "substring", "(I)Ljava/lang/String;") => {
                    let s = match self.obj(receiver) {
                        Some(HeapObj::Str(s)) => s.clone(),
                        _ => String::new(),
                    };
                    let units: Vec<u16> = s.encode_utf16().collect();
                    let begin = arg(0) as i32;
                    let end = if param_descs.len() > 1 {
                        arg(1) as i32
                    } else {
                        units.len() as i32
                    };
                    if begin < 0 || end > units.len() as i32 || begin > end {
                        return Some(Err(
                            self.fault("Ljava/lang/StringIndexOutOfBoundsException;")
                        ));
                    }
                    let sub = String::from_utf16_lossy(&units[begin as usize..end as usize]);
                    Ok(self.alloc(HeapObj::Str(sub)))
                }
                ("Ljava/lang/String;", "equals", "(Ljava/lang/Object;)Z") => {
                    let a = match self.obj(receiver) {
                        Some(HeapObj::Str(s)) => Some(s.clone()),
                        _ => None,
                    };
                    Ok(u64::from(a.is_some() && a == string_arg(self, 0)))
                }
                ("Ljava/lang/String;", "indexOf", "(Ljava/lang/String;)I") => {
                    let hay = match self.obj(receiver) {
                        Some(HeapObj::Str(s)) => s.clone(),
                        _ => String::new(),
                    };
                    let needle = string_arg(self, 0).unwrap_or_default();
                    // Java indexes by UTF-16 code unit.
                    let hay_units: Vec<u16> = hay.encode_utf16().collect();
                    let needle_units: Vec<u16> = needle.encode_utf16().collect();
                    let pos = hay_units
                        .windows(needle_units.len().max(1))
                        .position(|w| w == needle_units.as_slice())
                        .map(|p| p as i64)
                        .unwrap_or(-1);
                    Ok(pos as u64)
                }
                ("Ljava/lang/String;", "concat", "(Ljava/lang/String;)Ljava/lang/String;") => {
                    let a = match self.obj(receiver) {
                        Some(HeapObj::Str(s)) => s.clone(),
                        _ => String::new(),
                    };
                    let b = match string_arg(self, 0) {
                        Some(b) => b,
                        None => return Some(Err(self.fault("Ljava/lang/NullPointerException;"))),
                    };
                    Ok(self.alloc(HeapObj::Str(format!("{a}{b}"))))
                }
                ("Ljava/lang/String;", "intern", "()Ljava/lang/String;") => {
                    let value = match self.obj(receiver) {
                        Some(HeapObj::Str(s)) => s.clone(),
                        _ => String::new(),
                    };
                    Ok(self.intern_string(&value))
                }
                ("Ljava/lang/String;", "valueOf", _) => {
                    let text = self.format_value(&param_descs[0], arg(0));
                    Ok(self.alloc(HeapObj::Str(text)))
                }
                ("Ljava/lang/StringBuilder;", "<init>", "()V") => {
                    if let Some(HeapObj::Builder(s)) = self.obj_mut(receiver) {
                        s.clear();
                    }
                    Ok(0)
                }
                ("Ljava/lang/StringBuilder;", "<init>", "(Ljava/lang/String;)V") => {
                    let value = string_arg(self, 0).unwrap_or_default();
                    if let Some(HeapObj::Builder(s)) = self.obj_mut(receiver) {
                        *s = value;
                    }
                    Ok(0)
                }
                (
                    "Ljava/lang/StringBuilder;",
                    "append",
                    "(Ljava/lang/StringBuilder;)Ljava/lang/StringBuilder;",
                ) => {
                    let text = match self.obj(arg(0)) {
                        Some(HeapObj::Builder(s)) => s.clone(),
                        _ => "null".into(),
                    };
                    if let Some(HeapObj::Builder(s)) = self.obj_mut(receiver) {
                        s.push_str(&text);
                    }
                    Ok(receiver)
                }
                ("Ljava/lang/StringBuilder;", "append", _) => {
                    let text = if param_descs[0] == "Ljava/lang/String;" && arg(0) == 0 {
                        "null".to_string()
                    } else {
                        self.format_value(&param_descs[0], arg(0))
                    };
                    if let Some(HeapObj::Builder(s)) = self.obj_mut(receiver) {
                        s.push_str(&text);
                    }
                    Ok(receiver)
                }
                ("Ljava/lang/StringBuilder;", "toString", "()Ljava/lang/String;") => {
                    let s = match self.obj(receiver) {
                        Some(HeapObj::Builder(s)) => s.clone(),
                        _ => String::new(),
                    };
                    Ok(self.alloc(HeapObj::Str(s)))
                }
                ("Ljava/lang/StringBuilder;", "length", "()I") => Ok(match self.obj(receiver) {
                    Some(HeapObj::Builder(s)) => s.encode_utf16().count() as u64,
                    _ => 0,
                }),
                // Primitive wrappers.
                (wrapper, "valueOf", _)
                    if matches!(
                        wrapper,
                        "Ljava/lang/Integer;"
                            | "Ljava/lang/Long;"
                            | "Ljava/lang/Float;"
                            | "Ljava/lang/Double;"
                            | "Ljava/lang/Boolean;"
                            | "Ljava/lang/Byte;"
                            | "Ljava/lang/Short;"
                            | "Ljava/lang/Character;"
                    ) && param_descs.len() == 1
                        && param_descs[0].len() == 1 =>
                {
                    let mut fields = HashMap::new();
                    fields.insert(
                        (wrapper.to_string(), "value".into(), param_descs[0].clone()),
                        arg(0),
                    );
                    Ok(self.alloc(HeapObj::Instance {
                        class: wrapper.to_string(),
                        fields,
                    }))
                }
                (_, "intValue", "()I")
                | (_, "longValue", "()J")
                | (_, "floatValue", "()F")
                | (_, "doubleValue", "()D")
                | (_, "booleanValue", "()Z")
                | (_, "byteValue", "()B")
                | (_, "shortValue", "()S")
                | (_, "charValue", "()C")
                    if owner.starts_with("Ljava/lang/")
                        && matches!(
                            self.obj(receiver),
                            Some(HeapObj::Instance { fields, .. })
                                if fields.keys().any(|(_, n, _)| n == "value")
                        ) =>
                {
                    let raw = match self.obj(receiver) {
                        Some(HeapObj::Instance { fields, .. }) => fields
                            .iter()
                            .find(|((_, n, _), _)| n == "value")
                            .map(|(_, &v)| v)
                            .unwrap_or(0),
                        _ => 0,
                    };
                    // Stored bits already match the wrapper's type;
                    // cross-type xxxValue conversions are outside
                    // the simulated set's exercised surface.
                    Ok(raw)
                }
                ("Ljava/lang/Float;", "intBitsToFloat", "(I)F") => Ok(arg(0) as u32 as u64),
                ("Ljava/lang/Float;", "floatToRawIntBits", "(F)I")
                | ("Ljava/lang/Float;", "floatToIntBits", "(F)I") => Ok(arg(0) as u32 as u64),
                ("Ljava/lang/Float;", "isNaN", "(F)Z") => {
                    Ok(u64::from(f32::from_bits(arg(0) as u32).is_nan()))
                }
                ("Ljava/lang/Float;", "isInfinite", "(F)Z") => {
                    Ok(u64::from(f32::from_bits(arg(0) as u32).is_infinite()))
                }
                ("Ljava/lang/Double;", "longBitsToDouble", "(J)D") => Ok(arg(0)),
                ("Ljava/lang/Double;", "doubleToRawLongBits", "(D)J")
                | ("Ljava/lang/Double;", "doubleToLongBits", "(D)J") => Ok(arg(0)),
                ("Ljava/lang/Double;", "isNaN", "(D)Z") => {
                    Ok(u64::from(f64::from_bits(arg(0)).is_nan()))
                }
                ("Ljava/lang/Double;", "isInfinite", "(D)Z") => {
                    Ok(u64::from(f64::from_bits(arg(0)).is_infinite()))
                }
                (
                    "Ljava/lang/reflect/Array;",
                    "newInstance",
                    "(Ljava/lang/Class;[I)Ljava/lang/Object;",
                ) => {
                    let component = match self.obj(arg(0)) {
                        Some(HeapObj::ClassObj(d)) => d.clone(),
                        _ => return Some(Err(self.fault("Ljava/lang/NullPointerException;"))),
                    };
                    let dims: Vec<i32> = match self.obj(arg(1)) {
                        Some(HeapObj::Array { elems, .. }) => {
                            elems.iter().map(|&e| e as i32).collect()
                        }
                        _ => return Some(Err(self.fault("Ljava/lang/NullPointerException;"))),
                    };
                    fn build(
                        world: &mut RefWorld,
                        component: &str,
                        dims: &[i32],
                    ) -> Result<u64, Flow> {
                        if dims.is_empty() {
                            return Err(world.fault("Ljava/lang/IllegalArgumentException;"));
                        }
                        if dims[0] < 0 {
                            return Err(world.fault("Ljava/lang/NegativeArraySizeException;"));
                        }
                        let elem = if dims.len() == 1 {
                            component.to_string()
                        } else {
                            format!("[{}", build_elem(component, dims.len() - 1))
                        };
                        let mut elems = vec![0u64; dims[0] as usize];
                        if dims.len() > 1 {
                            for slot in elems.iter_mut() {
                                *slot = build(world, component, &dims[1..])?;
                            }
                        }
                        Ok(world.alloc(HeapObj::Array { elem, elems }))
                    }
                    fn build_elem(component: &str, extra_dims: usize) -> String {
                        let mut desc = component.to_string();
                        for _ in 1..extra_dims {
                            desc = format!("[{desc}");
                        }
                        desc
                    }
                    match build(self, &component, &dims) {
                        Ok(handle) => Ok(handle),
                        Err(flow) => return Some(Err(flow)),
                    }
                }
                ("Ljava/lang/Class;", "getSimpleName", "()Ljava/lang/String;") => {
                    let desc = match self.obj(receiver) {
                        Some(HeapObj::ClassObj(d)) => d.clone(),
                        _ => String::new(),
                    };
                    Ok(self.alloc(HeapObj::Str(simple_name(&desc))))
                }
                ("Ljava/lang/Class;", "getName", "()Ljava/lang/String;") => {
                    let desc = match self.obj(receiver) {
                        Some(HeapObj::ClassObj(d)) => d.clone(),
                        _ => String::new(),
                    };
                    Ok(self.alloc(HeapObj::Str(class_name(&desc))))
                }
                // Throwable message storage; subclasses that are not
                // fixture classes land here via the owner fallback.
                (_, "<init>", "()V") | (_, "<init>", "(Ljava/lang/String;)V")
                    if self.is_subtype(owner, "Ljava/lang/Throwable;") =>
                {
                    let message = if param_descs.is_empty() { 0 } else { arg(0) };
                    if let Some(HeapObj::Instance { fields, .. }) = self.obj_mut(receiver) {
                        fields.insert(
                            (
                                "Ljava/lang/Throwable;".into(),
                                "detailMessage".into(),
                                "Ljava/lang/String;".into(),
                            ),
                            message,
                        );
                    }
                    Ok(0)
                }
                (_, "getMessage", "()Ljava/lang/String;")
                    if self.is_subtype(owner, "Ljava/lang/Throwable;") =>
                {
                    Ok(match self.obj(receiver) {
                        Some(HeapObj::Instance { fields, .. }) => fields
                            .get(&(
                                "Ljava/lang/Throwable;".into(),
                                "detailMessage".into(),
                                "Ljava/lang/String;".into(),
                            ))
                            .copied()
                            .unwrap_or(0),
                        _ => 0,
                    })
                }
                _ => return None,
            })
        })();
        result
    }

    /// Java `String.valueOf`/`StringBuilder.append` formatting for
    /// the simulated types. Float/double use Rust's shortest
    /// round-trip formatting, which matches Java for the values
    /// the fixtures exercise (documented boundary).
    fn format_value(&self, desc: &str, raw: u64) -> String {
        match desc {
            "Z" => (raw & 1 != 0).to_string(),
            "B" => (raw as i8).to_string(),
            "C" => char::from_u32(raw as u32)
                .map(|c| c.to_string())
                .unwrap_or_default(),
            "S" => (raw as i16).to_string(),
            "I" => (raw as i32).to_string(),
            "J" => (raw as i64).to_string(),
            "F" => java_float(f32::from_bits(raw as u32) as f64, true),
            "D" => java_float(f64::from_bits(raw), false),
            _ => {
                if raw == 0 {
                    "null".into()
                } else {
                    match self.obj(raw) {
                        Some(HeapObj::Str(s)) => s.clone(),
                        Some(HeapObj::Builder(s)) => s.clone(),
                        Some(obj) => format!("{}@{raw:x}", obj.class_descriptor()),
                        None => "null".into(),
                    }
                }
            }
        }
    }
}

fn simple_name(desc: &str) -> String {
    if let Some(elem) = desc.strip_prefix('[') {
        return format!("{}[]", simple_name(elem));
    }
    match desc {
        "Z" => "boolean".into(),
        "B" => "byte".into(),
        "C" => "char".into(),
        "S" => "short".into(),
        "I" => "int".into(),
        "J" => "long".into(),
        "F" => "float".into(),
        "D" => "double".into(),
        "V" => "void".into(),
        _ => {
            let inner = desc.trim_start_matches('L').trim_end_matches(';');
            let last = inner.rsplit('/').next().unwrap_or(inner);
            last.rsplit('$').next().unwrap_or(last).to_string()
        }
    }
}

fn class_name(desc: &str) -> String {
    if desc.starts_with('[') {
        return desc.replace('/', ".");
    }
    match desc {
        "Z" => "boolean".into(),
        "B" => "byte".into(),
        "C" => "char".into(),
        "S" => "short".into(),
        "I" => "int".into(),
        "J" => "long".into(),
        "F" => "float".into(),
        "D" => "double".into(),
        "V" => "void".into(),
        _ => desc
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('/', "."),
    }
}

fn java_float(v: f64, _is_float: bool) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    let s = v.to_string();
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{s}.0")
    }
}

impl RefWorld {
    /// Execute one emitted method frame. `slots` fills the
    /// parameter area (`registers_size - ins_size ..`) in order,
    /// wide values occupying two slots (second ignored, §5.1).
    /// Returns the raw return value and the return opcode.
    fn exec_frame(&mut self, method_id: usize, slots: &[u64]) -> FResult<(u64, u8)> {
        self.depth += 1;
        if self.depth > 512 {
            self.depth -= 1;
            return Err(self.fault("Ljava/lang/StackOverflowError;"));
        }
        let result = self.exec_frame_inner(method_id, slots);
        self.depth -= 1;
        result
    }

    fn exec_frame_inner(&mut self, method_id: usize, slots: &[u64]) -> FResult<(u64, u8)> {
        let section = self.methods_section.clone();
        let method_count = u32_at(&section, 0)? as usize;
        if method_id >= method_count {
            return Err(RefError::BadSection("method_id out of range").into());
        }
        let dir_off = u32_at(&section, 4)? as usize;
        let code_blob_off = u32_at(&section, 16)? as usize;
        let try_blob_off = u32_at(&section, 24)? as usize;
        let meta = dir_off + method_id * 32;
        let code_off = code_blob_off + u32_at(&section, meta + 4)? as usize;
        let code_len = u32_at(&section, meta + 8)? as usize;
        let try_start = u32_at(&section, meta + 12)? as usize;
        let registers = u16_at(&section, meta + 20)? as usize;
        let ins = u16_at(&section, meta + 22)? as usize;
        let try_count = u16_at(&section, meta + 24)? as usize;
        let code: Vec<u8> = section
            .get(code_off..code_off + code_len)
            .ok_or(RefError::Truncated)?
            .to_vec();
        let mut tries = Vec::new();
        for i in 0..try_count {
            let t = try_blob_off + (try_start + i) * 16;
            tries.push((
                u32_at(&section, t)? as usize,
                u32_at(&section, t + 4)? as usize,
                u32_at(&section, t + 8)? as usize,
                u32_at(&section, t + 12)?,
            ));
        }

        let mut regs = vec![0u64; registers.max(1)];
        let base = registers.saturating_sub(ins);
        for (i, &value) in slots.iter().enumerate() {
            if base + i < regs.len() {
                regs[base + i] = value;
            }
        }
        let get = |regs: &[u64], r: u8| -> Result<u64, RefError> {
            regs.get(r as usize)
                .copied()
                .ok_or(RefError::BadRegister(r))
        };
        let mut pending_result: u64 = 0;
        let mut pending_exception: u64 = 0;
        let mut pc = 0usize;

        // Route a thrown exception handle through the try table:
        // first entry covering the faulting instruction whose catch
        // type is catch-all or a supertype of the exception class.
        macro_rules! route {
            ($handle:expr, $start:expr) => {{
                let handle = $handle;
                let exc_class = self
                    .obj(handle)
                    .map(|o| o.class_descriptor())
                    .unwrap_or_default();
                match tries.iter().find(|(s, e, _, catch)| {
                    *s <= $start
                        && $start < *e
                        && (*catch == u32::MAX
                            || self
                                .pool_type_desc(*catch)
                                .is_some_and(|d| self.is_subtype(&exc_class, &d)))
                }) {
                    Some((_, _, handler, _)) => {
                        pending_exception = handle;
                        pc = *handler;
                        continue;
                    }
                    None => return Err(Flow::Thrown(handle)),
                }
            }};
        }
        macro_rules! fault {
            ($class:expr, $start:expr) => {{
                let handle = self.new_exception($class);
                route!(handle, $start)
            }};
        }

        loop {
            self.steps += 1;
            if self.steps > 100_000_000 {
                return Err(RefError::StepLimit.into());
            }
            let start = pc;
            let wire = *code.get(pc).ok_or(RefError::NoReturn)?;
            let op = self.perm.decode(wire);
            pc += 1;
            let rd_u8 = |pc: &mut usize| -> Result<u8, RefError> {
                let v = *code.get(*pc).ok_or(RefError::Truncated)?;
                *pc += 1;
                Ok(v)
            };
            let rd_u32 = |pc: &mut usize| -> Result<u32, RefError> {
                let v = u32_at(&code, *pc)?;
                *pc += 4;
                Ok(v)
            };
            let rd_i32 = |pc: &mut usize| -> Result<i32, RefError> { Ok(rd_u32(pc)? as i32) };
            macro_rules! set_reg {
                ($dst:expr, $value:expr) => {
                    *regs
                        .get_mut($dst as usize)
                        .ok_or(RefError::BadRegister($dst))? = $value
                };
            }
            match op {
                0x00 => {}
                0x01..=0x03 => {
                    let (dst, src) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let v = get(&regs, src)?;
                    set_reg!(dst, v);
                }
                0x04 => {
                    let dst = rd_u8(&mut pc)?;
                    let v = rd_i32(&mut pc)?;
                    set_reg!(dst, v as i64 as u64);
                }
                0x05 => {
                    let dst = rd_u8(&mut pc)?;
                    let lo = rd_u32(&mut pc)? as u64;
                    let hi = rd_u32(&mut pc)? as u64;
                    set_reg!(dst, lo | (hi << 32));
                }
                0x06 => {
                    let dst = rd_u8(&mut pc)?;
                    set_reg!(dst, 0);
                }
                0x07 => {
                    // CONST_STR: interned canonical object,
                    // mirroring the device interpreter.
                    let dst = rd_u8(&mut pc)?;
                    let string_idx = rd_u32(&mut pc)?;
                    let value = self.pool_string(string_idx).unwrap_or_default();
                    let handle = self.intern_string(&value);
                    set_reg!(dst, handle);
                }
                0x08 => {
                    let dst = rd_u8(&mut pc)?;
                    let type_idx = rd_u32(&mut pc)?;
                    let desc = self.pool_type_desc(type_idx).unwrap_or_default();
                    let handle = self.alloc(HeapObj::ClassObj(desc));
                    set_reg!(dst, handle);
                }
                0x10 => return Ok((0, op)),
                0x11..=0x13 => {
                    let src = rd_u8(&mut pc)?;
                    return Ok((get(&regs, src)?, op));
                }
                0x14 => {
                    let rel = rd_i32(&mut pc)?;
                    pc = (start as i64 + rel as i64) as usize;
                }
                0x15 => {
                    let (lhs, rhs, cond) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let rel = rd_i32(&mut pc)?;
                    let (a, b) = (get(&regs, lhs)? as i32, get(&regs, rhs)? as i32);
                    if branch(cond, a, b) {
                        pc = (start as i64 + rel as i64) as usize;
                    }
                }
                0x16 => {
                    let (lhs, cond) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let rel = rd_i32(&mut pc)?;
                    if branch(cond, get(&regs, lhs)? as i32, 0) {
                        pc = (start as i64 + rel as i64) as usize;
                    }
                }
                0x17 => {
                    // IF_OBJ: identity comparison of handles.
                    let (lhs, rhs, cond) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let rel = rd_i32(&mut pc)?;
                    let equal = get(&regs, lhs)? == get(&regs, rhs)?;
                    if (cond == 0) == equal {
                        pc = (start as i64 + rel as i64) as usize;
                    }
                }
                0x18 => {
                    let (lhs, cond) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let rel = rd_i32(&mut pc)?;
                    let is_null = get(&regs, lhs)? == 0;
                    if (cond == 0) == is_null {
                        pc = (start as i64 + rel as i64) as usize;
                    }
                }
                0x19 => {
                    let src = rd_u8(&mut pc)?;
                    let count = rd_u32(&mut pc)? as usize;
                    let value = get(&regs, src)? as i32;
                    let mut target = None;
                    for _ in 0..count {
                        let key = rd_i32(&mut pc)?;
                        let rel = rd_i32(&mut pc)?;
                        if key == value {
                            target = Some(rel);
                        }
                    }
                    let default_rel = rd_i32(&mut pc)?;
                    pc = (start as i64 + target.unwrap_or(default_rel) as i64) as usize;
                }
                0x1a => {
                    let src = rd_u8(&mut pc)?;
                    let handle = get(&regs, src)?;
                    if handle == 0 {
                        fault!("Ljava/lang/NullPointerException;", start);
                    }
                    route!(handle, start);
                }
                0x1b => {
                    let dst = rd_u8(&mut pc)?;
                    set_reg!(dst, pending_exception);
                }
                0x20..=0x3f => {
                    let (dst, lhs, rhs) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let (a, b) = (get(&regs, lhs)?, get(&regs, rhs)?);
                    match bin(op, a, b) {
                        Some(v) => set_reg!(dst, v),
                        None => fault!("Ljava/lang/ArithmeticException;", start),
                    }
                }
                0x40 => {
                    let (dst, lhs, rhs, kind) = (
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                    );
                    let (a, b) = (get(&regs, lhs)?, get(&regs, rhs)?);
                    let v = cmp_wide(kind, a, b);
                    set_reg!(dst, v as i64 as u64);
                }
                0x41 | 0x42 => {
                    let (dst, src, sub) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let v = unary(op == 0x42, sub, get(&regs, src)?);
                    set_reg!(dst, v);
                }
                0x43 => {
                    let (dst, reg) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let imm = rd_i32(&mut pc)?;
                    let (sub, side) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let a = get(&regs, reg)? as i32;
                    let (l, r) = if side == 1 { (imm, a) } else { (a, imm) };
                    match bin_i32(sub, l, r) {
                        Some(v) => set_reg!(dst, v as i64 as u64),
                        None => fault!("Ljava/lang/ArithmeticException;", start),
                    }
                }
                0x50 => {
                    let dst = rd_u8(&mut pc)?;
                    let type_idx = rd_u32(&mut pc)?;
                    let desc = self.pool_type_desc(type_idx).unwrap_or_default();
                    match self.new_instance(&desc) {
                        Ok(handle) => set_reg!(dst, handle),
                        Err(Flow::Thrown(h)) => route!(h, start),
                        Err(e) => return Err(e),
                    }
                }
                0x51 => {
                    // NEW_OBJECT: fused new-instance + <init>;
                    // args[0] is the receiver register.
                    let dst = rd_u8(&mut pc)?;
                    let type_idx = rd_u32(&mut pc)?;
                    let method_idx = rd_u32(&mut pc)?;
                    let argc = rd_u8(&mut pc)? as usize;
                    let mut argv = Vec::new();
                    for _ in 0..argc {
                        argv.push(rd_u8(&mut pc)?);
                    }
                    let desc = self.pool_type_desc(type_idx).unwrap_or_default();
                    let handle = match self.new_instance(&desc) {
                        Ok(h) => h,
                        Err(Flow::Thrown(h)) => route!(h, start),
                        Err(e) => return Err(e),
                    };
                    set_reg!(dst, handle);
                    let Some((owner, name, mdesc, param_kinds, _)) = self.pool_method(method_idx)
                    else {
                        return Err(RefError::BadSection("new-object method pool").into());
                    };
                    let params = collect_params(&regs, &argv, 1, &param_kinds)?;
                    match self.invoke(0x65, &owner, &name, &mdesc, handle, &params) {
                        Ok(_) => {}
                        Err(Flow::Thrown(h)) => route!(h, start),
                        Err(e) => return Err(e),
                    }
                }
                0x52 => {
                    let reg = rd_u8(&mut pc)?;
                    let type_idx = rd_u32(&mut pc)?;
                    let handle = get(&regs, reg)?;
                    if handle != 0 {
                        let desc = self.pool_type_desc(type_idx).unwrap_or_default();
                        if !self.handle_is_subtype(handle, &desc) {
                            fault!("Ljava/lang/ClassCastException;", start);
                        }
                    }
                }
                0x53 => {
                    let (dst, src) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let type_idx = rd_u32(&mut pc)?;
                    let handle = get(&regs, src)?;
                    let desc = self.pool_type_desc(type_idx).unwrap_or_default();
                    let yes = handle != 0 && self.handle_is_subtype(handle, &desc);
                    set_reg!(dst, u64::from(yes));
                }
                0x54 => {
                    let (dst, size_reg) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let type_idx = rd_u32(&mut pc)?;
                    let size = get(&regs, size_reg)? as i32;
                    if size < 0 {
                        fault!("Ljava/lang/NegativeArraySizeException;", start);
                    }
                    let desc = self.pool_type_desc(type_idx).unwrap_or_default();
                    let elem = desc.strip_prefix('[').unwrap_or(&desc).to_string();
                    let handle = self.alloc(HeapObj::Array {
                        elem,
                        elems: vec![0; size as usize],
                    });
                    set_reg!(dst, handle);
                }
                0x55 => {
                    let (dst, src) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                    let handle = get(&regs, src)?;
                    if handle == 0 {
                        fault!("Ljava/lang/NullPointerException;", start);
                    }
                    match self.obj(handle) {
                        Some(HeapObj::Array { elems, .. }) => {
                            let len = elems.len() as u64;
                            set_reg!(dst, len);
                        }
                        _ => fault!("Ljava/lang/ClassCastException;", start),
                    }
                }
                0x56 => {
                    let (kind, dst, array, index) = (
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                    );
                    let handle = get(&regs, array)?;
                    let idx = get(&regs, index)? as i32;
                    if handle == 0 {
                        fault!("Ljava/lang/NullPointerException;", start);
                    }
                    let value = match self.obj(handle) {
                        Some(HeapObj::Array { elems, .. }) => {
                            if idx < 0 || idx as usize >= elems.len() {
                                None
                            } else {
                                Some(extend_elem(kind, elems[idx as usize]))
                            }
                        }
                        _ => None,
                    };
                    match value {
                        Some(v) => set_reg!(dst, v),
                        None => fault!("Ljava/lang/ArrayIndexOutOfBoundsException;", start),
                    }
                }
                0x57 => {
                    let (kind, value_reg, array, index) = (
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                        rd_u8(&mut pc)?,
                    );
                    let handle = get(&regs, array)?;
                    let idx = get(&regs, index)? as i32;
                    let value = get(&regs, value_reg)?;
                    if handle == 0 {
                        fault!("Ljava/lang/NullPointerException;", start);
                    }
                    let elem_desc = match self.obj(handle) {
                        Some(HeapObj::Array { elem, elems }) => {
                            if idx < 0 || idx as usize >= elems.len() {
                                fault!("Ljava/lang/ArrayIndexOutOfBoundsException;", start);
                            }
                            elem.clone()
                        }
                        _ => fault!("Ljava/lang/ClassCastException;", start),
                    };
                    if kind == 0 && value != 0 && !self.handle_is_subtype(value, &elem_desc) {
                        fault!("Ljava/lang/ArrayStoreException;", start);
                    }
                    if let Some(HeapObj::Array { elems, .. }) = self.obj_mut(handle) {
                        elems[idx as usize] = truncate_elem(kind, value);
                    }
                }
                0x58 => {
                    let array = rd_u8(&mut pc)?;
                    let width = u16_at(&code, pc)? as usize;
                    pc += 2;
                    let byte_len = rd_u32(&mut pc)? as usize;
                    let data: Vec<u8> = code
                        .get(pc..pc + byte_len)
                        .ok_or(RefError::Truncated)?
                        .to_vec();
                    pc += byte_len;
                    let handle = get(&regs, array)?;
                    if handle == 0 {
                        fault!("Ljava/lang/NullPointerException;", start);
                    }
                    let count = byte_len.checked_div(width).unwrap_or(0);
                    let array_len = match self.obj(handle) {
                        Some(HeapObj::Array { elems, .. }) => elems.len(),
                        _ => fault!("Ljava/lang/ClassCastException;", start),
                    };
                    if count > array_len {
                        fault!("Ljava/lang/ArrayIndexOutOfBoundsException;", start);
                    }
                    if let Some(HeapObj::Array { elems, .. }) = self.obj_mut(handle) {
                        for i in 0..count {
                            let mut v = 0u64;
                            for b in 0..width.min(8) {
                                v |= (data[i * width + b] as u64) << (8 * b);
                            }
                            elems[i] = v;
                        }
                    }
                }
                0x59 => {
                    let type_idx = rd_u32(&mut pc)?;
                    let argc = rd_u8(&mut pc)? as usize;
                    let mut argv = Vec::new();
                    for _ in 0..argc {
                        argv.push(rd_u8(&mut pc)?);
                    }
                    let desc = self.pool_type_desc(type_idx).unwrap_or_default();
                    let elem = desc.strip_prefix('[').unwrap_or(&desc).to_string();
                    let mut elems = Vec::new();
                    for &reg in &argv {
                        let value = get(&regs, reg)?;
                        if elem.starts_with('L') || elem.starts_with('[') {
                            if value != 0 && !self.handle_is_subtype(value, &elem) {
                                fault!("Ljava/lang/ArrayStoreException;", start);
                            }
                            elems.push(value);
                        } else {
                            elems.push(truncate_elem(kind_of_desc(&elem), value));
                        }
                    }
                    pending_result = self.alloc(HeapObj::Array { elem, elems });
                }
                0x60 | 0x62 => {
                    // IGET / SGET: dst [obj] field_idx kind
                    let dst = rd_u8(&mut pc)?;
                    let obj_reg = if op == 0x60 {
                        Some(rd_u8(&mut pc)?)
                    } else {
                        None
                    };
                    let field_idx = rd_u32(&mut pc)?;
                    let _kind = rd_u8(&mut pc)?;
                    let Some((owner, name, desc, _)) = self.pool_field(field_idx) else {
                        return Err(RefError::BadSection("field pool").into());
                    };
                    let value = if let Some(obj_reg) = obj_reg {
                        let handle = get(&regs, obj_reg)?;
                        if handle == 0 {
                            fault!("Ljava/lang/NullPointerException;", start);
                        }
                        let receiver_class = self
                            .obj(handle)
                            .map(|o| o.class_descriptor())
                            .unwrap_or_default();
                        let declaring = self.field_owner(&receiver_class, &name, &desc);
                        match self.obj(handle) {
                            Some(HeapObj::Instance { fields, .. }) => fields
                                .get(&(declaring, name.clone(), desc.clone()))
                                .copied()
                                .unwrap_or(0),
                            _ => {
                                return Err(RefError::UnsupportedMethod(format!(
                                    "field {owner}->{name}:{desc} on non-instance"
                                ))
                                .into())
                            }
                        }
                    } else if name == "TYPE" {
                        // Primitive class literals compile to
                        // e.g. Integer.TYPE, not const-class.
                        match primitive_type_desc(&owner) {
                            Some(desc) => self.alloc(HeapObj::ClassObj(desc.to_string())),
                            None => 0,
                        }
                    } else {
                        if let Some(constant) = jdk_static_constant(&owner, &name) {
                            constant
                        } else {
                            match self.ensure_init(&owner) {
                                Ok(()) => {}
                                Err(Flow::Thrown(h)) => route!(h, start),
                                Err(e) => return Err(e),
                            }
                            let declaring = self.field_owner(&owner, &name, &desc);
                            self.statics
                                .get(&(declaring, name.clone(), desc.clone()))
                                .copied()
                                .unwrap_or(0)
                        }
                    };
                    set_reg!(dst, value);
                }
                0x61 | 0x63 => {
                    // IPUT / SPUT: value [obj] field_idx kind
                    let value_reg = rd_u8(&mut pc)?;
                    let obj_reg = if op == 0x61 {
                        Some(rd_u8(&mut pc)?)
                    } else {
                        None
                    };
                    let field_idx = rd_u32(&mut pc)?;
                    let _kind = rd_u8(&mut pc)?;
                    let value = get(&regs, value_reg)?;
                    let Some((owner, name, desc, _)) = self.pool_field(field_idx) else {
                        return Err(RefError::BadSection("field pool").into());
                    };
                    if let Some(obj_reg) = obj_reg {
                        let handle = get(&regs, obj_reg)?;
                        if handle == 0 {
                            fault!("Ljava/lang/NullPointerException;", start);
                        }
                        let receiver_class = self
                            .obj(handle)
                            .map(|o| o.class_descriptor())
                            .unwrap_or_default();
                        let declaring = self.field_owner(&receiver_class, &name, &desc);
                        match self.obj_mut(handle) {
                            Some(HeapObj::Instance { fields, .. }) => {
                                fields.insert((declaring, name, desc), value);
                            }
                            _ => {
                                return Err(RefError::UnsupportedMethod(format!(
                                    "field {owner}->{name}:{desc} on non-instance"
                                ))
                                .into())
                            }
                        }
                    } else {
                        match self.ensure_init(&owner) {
                            Ok(()) => {}
                            Err(Flow::Thrown(h)) => route!(h, start),
                            Err(e) => return Err(e),
                        }
                        let declaring = self.field_owner(&owner, &name, &desc);
                        self.statics.insert((declaring, name, desc), value);
                    }
                }
                0x64..=0x68 => {
                    let method_idx = rd_u32(&mut pc)?;
                    let argc = rd_u8(&mut pc)? as usize;
                    let mut argv = Vec::new();
                    for _ in 0..argc {
                        argv.push(rd_u8(&mut pc)?);
                    }
                    let Some((owner, name, desc, param_kinds, _)) = self.pool_method(method_idx)
                    else {
                        return Err(RefError::BadSection("method pool").into());
                    };
                    let is_static = op == 0x66;
                    let receiver = if is_static {
                        0
                    } else {
                        match argv.first() {
                            Some(&reg) => get(&regs, reg)?,
                            None => 0,
                        }
                    };
                    let skip = usize::from(!is_static);
                    let params = collect_params(&regs, &argv, skip, &param_kinds)?;
                    match self.invoke(op, &owner, &name, &desc, receiver, &params) {
                        Ok(raw) => pending_result = raw,
                        Err(Flow::Thrown(h)) => route!(h, start),
                        Err(e) => return Err(e),
                    }
                }
                0x69..=0x6b => {
                    let dst = rd_u8(&mut pc)?;
                    set_reg!(dst, pending_result);
                }
                0x70 | 0x71 => {
                    // MONITOR_ENTER/EXIT: single-threaded heap, so
                    // locking is a no-op; a null receiver faults
                    // with NPE exactly as on device.
                    let reg = rd_u8(&mut pc)?;
                    if get(&regs, reg)? == 0 {
                        let h = self.new_exception("Ljava/lang/NullPointerException;");
                        route!(h, start);
                    }
                }
                _ => return Err(RefError::Unsupported(op).into()),
            }
            if pc > code.len() {
                return Err(RefError::BadPc(pc).into());
            }
        }
    }
}

/// Map invoke argument registers (one entry per Dalvik word, wide
/// parameters occupying two consecutive entries) to one raw value
/// per parameter. `skip` is 1 when `argv[0]` is the receiver.
fn collect_params(
    regs: &[u64],
    argv: &[u8],
    skip: usize,
    param_kinds: &[u8],
) -> Result<Vec<u64>, RefError> {
    let mut params = Vec::new();
    let mut cursor = skip;
    for &kind in param_kinds {
        let reg = argv.get(cursor).copied().unwrap_or(0);
        params.push(
            regs.get(reg as usize)
                .copied()
                .ok_or(RefError::BadRegister(reg))?,
        );
        cursor += if kind == 6 || kind == 8 { 2 } else { 1 };
    }
    Ok(params)
}

/// value_kind code for a descriptor (protocol §value_kind).
fn kind_of_desc(desc: &str) -> u8 {
    match desc.as_bytes().first() {
        Some(b'Z') => 1,
        Some(b'B') => 2,
        Some(b'C') => 3,
        Some(b'S') => 4,
        Some(b'I') => 5,
        Some(b'J') => 6,
        Some(b'F') => 7,
        Some(b'D') => 8,
        Some(b'V') => 9,
        _ => 0,
    }
}

/// Sign/zero extension applied by `aget-*` for sub-word kinds;
/// float/double/long/object bits pass through unchanged.
fn extend_elem(kind: u8, raw: u64) -> u64 {
    match kind {
        1 => raw & 1,
        2 => raw as u8 as i8 as i64 as u64,
        3 => raw & 0xffff,
        4 => raw as u16 as i16 as i64 as u64,
        5 | 7 => raw as u32 as i32 as i64 as u64,
        _ => raw,
    }
}

/// Truncation applied by `aput-*` for sub-word kinds. Float bits
/// are kept in the low 32 bits so a later `aget-float` returns
/// the identical bit pattern.
fn truncate_elem(kind: u8, raw: u64) -> u64 {
    match kind {
        1 => raw & 1,
        2 => raw & 0xff,
        3 | 4 => raw & 0xffff,
        5 | 7 => raw & 0xffff_ffff,
        _ => raw,
    }
}

fn primitive_type_desc(owner: &str) -> Option<&'static str> {
    Some(match owner {
        "Ljava/lang/Boolean;" => "Z",
        "Ljava/lang/Byte;" => "B",
        "Ljava/lang/Character;" => "C",
        "Ljava/lang/Short;" => "S",
        "Ljava/lang/Integer;" => "I",
        "Ljava/lang/Long;" => "J",
        "Ljava/lang/Float;" => "F",
        "Ljava/lang/Double;" => "D",
        "Ljava/lang/Void;" => "V",
        _ => return None,
    })
}

fn jdk_static_constant(owner: &str, name: &str) -> Option<u64> {
    Some(match (owner, name) {
        ("Ljava/lang/Integer;", "MAX_VALUE") => i32::MAX as i64 as u64,
        ("Ljava/lang/Integer;", "MIN_VALUE") => i32::MIN as i64 as u64,
        ("Ljava/lang/Long;", "MAX_VALUE") => i64::MAX as u64,
        ("Ljava/lang/Long;", "MIN_VALUE") => i64::MIN as u64,
        ("Ljava/lang/Float;", "NaN") => f32::NAN.to_bits() as u64,
        ("Ljava/lang/Float;", "POSITIVE_INFINITY") => f32::INFINITY.to_bits() as u64,
        ("Ljava/lang/Float;", "NEGATIVE_INFINITY") => f32::NEG_INFINITY.to_bits() as u64,
        ("Ljava/lang/Float;", "MAX_VALUE") => f32::MAX.to_bits() as u64,
        ("Ljava/lang/Double;", "NaN") => f64::NAN.to_bits(),
        ("Ljava/lang/Double;", "POSITIVE_INFINITY") => f64::INFINITY.to_bits(),
        ("Ljava/lang/Double;", "NEGATIVE_INFINITY") => f64::NEG_INFINITY.to_bits(),
        ("Ljava/lang/Double;", "MAX_VALUE") => f64::MAX.to_bits(),
        ("Ljava/lang/Boolean;", "TRUE") | ("Ljava/lang/Boolean;", "FALSE") => return None,
        _ => return None,
    })
}

/// Execute method `method_id` from an emitted `SEC_VMP_METHODS`
/// section without a class registry (scalar/control-flow entry
/// point kept for existing callers). `args` fill the parameter
/// slots (`registers_size - ins_size ..`) in order, wide values
/// taking two slots. Object ops still execute over a fresh heap,
/// but invoke dispatch has no fixture classes registered, so
/// only the simulated JDK set resolves.
pub fn execute(
    methods_section: &[u8],
    pools_section: &[u8],
    perm: &OpcodePermutation,
    method_id: usize,
    args: &[RefValue],
) -> Result<RefValue, RefError> {
    let mut world = RefWorld::new(methods_section, pools_section, perm);
    match world.execute(method_id, args) {
        Err(RefError::Thrown(desc)) if desc == "Ljava/lang/ArithmeticException;" => {
            Err(RefError::DivByZero)
        }
        other => other,
    }
}
fn branch(cond: u8, a: i32, b: i32) -> bool {
    match cond {
        0 => a == b,
        1 => a != b,
        2 => a < b,
        3 => a >= b,
        4 => a <= b,
        _ => a > b,
    }
}

fn bin_i32(sub: u8, a: i32, b: i32) -> Option<i32> {
    Some(match sub {
        0 => a.wrapping_add(b),
        1 => a.wrapping_sub(b),
        2 => a.wrapping_mul(b),
        3 => {
            if b == 0 {
                return None;
            }
            a.wrapping_div(b)
        }
        4 => {
            if b == 0 {
                return None;
            }
            a.wrapping_rem(b)
        }
        5 => a & b,
        6 => a | b,
        7 => a ^ b,
        8 => a.wrapping_shl(b as u32),
        9 => a.wrapping_shr(b as u32),
        _ => ((a as u32).wrapping_shr(b as u32)) as i32,
    })
}

fn bin_i64(sub: u8, a: i64, b: i64) -> Option<i64> {
    Some(match sub {
        0 => a.wrapping_add(b),
        1 => a.wrapping_sub(b),
        2 => a.wrapping_mul(b),
        3 => {
            if b == 0 {
                return None;
            }
            a.wrapping_div(b)
        }
        4 => {
            if b == 0 {
                return None;
            }
            a.wrapping_rem(b)
        }
        5 => a & b,
        6 => a | b,
        7 => a ^ b,
        8 => a.wrapping_shl(b as u32),
        9 => a.wrapping_shr(b as u32),
        _ => ((a as u64).wrapping_shr(b as u32)) as i64,
    })
}

/// None = arithmetic fault (integer division by zero).
fn bin(op: u8, a: u64, b: u64) -> Option<u64> {
    Some(match op {
        0x20..=0x2a => bin_i32(op - 0x20, a as i32, b as i32)? as i64 as u64,
        0x2b..=0x35 => bin_i64(op - 0x2b, a as i64, b as i64)? as u64,
        0x36..=0x3a => {
            let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
            let v = match op - 0x36 {
                0 => x + y,
                1 => x - y,
                2 => x * y,
                3 => x / y,
                _ => x % y,
            };
            v.to_bits() as u64
        }
        _ => {
            let (x, y) = (f64::from_bits(a), f64::from_bits(b));
            let v = match op - 0x3b {
                0 => x + y,
                1 => x - y,
                2 => x * y,
                3 => x / y,
                _ => x % y,
            };
            v.to_bits()
        }
    })
}

fn cmp_wide(kind: u8, a: u64, b: u64) -> i32 {
    match kind {
        0 | 1 => {
            let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
            if x.is_nan() || y.is_nan() {
                if kind == 0 {
                    -1
                } else {
                    1
                }
            } else if x < y {
                -1
            } else if x > y {
                1
            } else {
                0
            }
        }
        2 | 3 => {
            let (x, y) = (f64::from_bits(a), f64::from_bits(b));
            if x.is_nan() || y.is_nan() {
                if kind == 2 {
                    -1
                } else {
                    1
                }
            } else if x < y {
                -1
            } else if x > y {
                1
            } else {
                0
            }
        }
        _ => (a as i64).cmp(&(b as i64)) as i32,
    }
}

fn unary(is_cast: bool, sub: u8, a: u64) -> u64 {
    if !is_cast {
        return match sub {
            0 => (a as i32).wrapping_neg() as i64 as u64,
            1 => !(a as i32) as i64 as u64,
            2 => (a as i64).wrapping_neg() as u64,
            3 => !(a as i64) as u64,
            4 => (-f32::from_bits(a as u32)).to_bits() as u64,
            _ => (-f64::from_bits(a)).to_bits(),
        };
    }
    // Java saturating float->int conversion is Rust `as` semantics.
    match sub {
        0 => a as i32 as i64 as u64,
        1 => (a as i32 as f32).to_bits() as u64,
        2 => (a as i32 as f64).to_bits(),
        3 => a as i64 as i32 as i64 as u64,
        4 => (a as i64 as f32).to_bits() as u64,
        5 => (a as i64 as f64).to_bits(),
        6 => f32::from_bits(a as u32) as i32 as i64 as u64,
        7 => (f32::from_bits(a as u32) as i64) as u64,
        8 => (f32::from_bits(a as u32) as f64).to_bits(),
        9 => f64::from_bits(a) as i32 as i64 as u64,
        10 => (f64::from_bits(a) as i64) as u64,
        11 => (f64::from_bits(a) as f32).to_bits() as u64,
        12 => a as i8 as i64 as u64,
        13 => a as u16 as u64,
        _ => a as i16 as i64 as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractor::{lower_method, MethodSig, Signature, Symbols};
    use crate::model::{CatchHandler, CodeItem, TryItem};
    use crate::shld_emit::emit_sections;

    struct NoSyms;
    impl Symbols for NoSyms {
        fn method(&self, _: u32) -> Option<MethodSig> {
            None
        }
        fn type_descriptor(&self, _: u32) -> Option<String> {
            None
        }
        fn field_descriptor(&self, _: u32) -> Option<String> {
            None
        }
    }

    fn run(code: CodeItem, params: &[&str], ret: &str, args: &[RefValue]) -> RefValue {
        let sig = Signature {
            is_static: true,
            is_synchronized: false,
            this_descriptor: None,
            params: params.iter().map(|s| s.to_string()).collect(),
            return_descriptor: ret.into(),
        };
        let m = lower_method(&code, &sig, &NoSyms).unwrap();
        let perm = OpcodePermutation::from_seed(9);
        let sections = emit_sections(&[m], &NoSyms, &perm).unwrap();
        execute(&sections.methods, &sections.pools, &perm, 0, args).unwrap()
    }

    fn code(insns: Vec<u16>, registers: u16, ins: u16) -> CodeItem {
        CodeItem {
            registers_size: registers,
            ins_size: ins,
            outs_size: 0,
            debug_info_off: 0,
            debug_info: None,
            insns,
            tries: Vec::new(),
            handlers: Vec::new(),
        }
    }

    #[test]
    fn equivalence_loop_sum() {
        // static sum(I)I: v2 = n; v0 = 0 acc; v1 = 1 i
        // loop: if-gt v1, v2, +6 -> return acc
        //       add-int v0, v0, v1; add-int/lit8 v1, v1, 1; goto -5
        //       return v0
        let c = code(
            vec![
                0x0012, // const/4 v0, 0
                0x1112, // const/4 v1, 1
                0x2136, 7, // if-gt v1, v2, +7 (pc2 -> pc9)
                0x0090, 0x0100, // add-int v0, v0, v1
                0x01d8, 0x0101, // add-int/lit8 v1, v1, 1
                0xfa28, // goto -6 (pc8 -> pc2)
                0x000f, // return v0
            ],
            3,
            1,
        );
        assert_eq!(
            run(c.clone(), &["I"], "I", &[RefValue::I32(10)]),
            RefValue::I32(55)
        );
        assert_eq!(run(c, &["I"], "I", &[RefValue::I32(0)]), RefValue::I32(0));
    }

    #[test]
    fn equivalence_switch_and_wide_float() {
        // Rebuild precisely: switch pc0 len3; default pc3 const/4 -1, pc4 return;
        // case1 pc5 const/16 v0,10 (len2), pc7 return; case2 pc8 const/16 20, pc10 return;
        // payload pc11: ident,size2,first1, targets +5,+8
        let c = code(
            vec![
                0x022b, 11, 0, 0xf012, 0x000f, 0x0013, 10, 0x000f, 0x0013, 20, 0x000f, 0x0100, 2,
                1, 0, 5, 0, 8, 0,
            ],
            3,
            1,
        );
        assert_eq!(
            run(c.clone(), &["I"], "I", &[RefValue::I32(1)]),
            RefValue::I32(10)
        );
        assert_eq!(
            run(c.clone(), &["I"], "I", &[RefValue::I32(2)]),
            RefValue::I32(20)
        );
        assert_eq!(run(c, &["I"], "I", &[RefValue::I32(9)]), RefValue::I32(-1));
        // add-long v0, v2, v2 ; return-wide v0 (param J at v2)
        let c = code(vec![0x009b, 0x0202, 0x0010], 4, 2);
        assert_eq!(run(c, &["J"], "J", &[RefValue::I64(21)]), RefValue::I64(42));
        // add-float v0, v1, v1 ; return v0 (param F at v1)
        let c = code(vec![0x00a6, 0x0101, 0x000f], 2, 1);
        assert_eq!(
            run(c, &["F"], "F", &[RefValue::F32(1.5)]),
            RefValue::I32(3.0f32.to_bits() as i32)
        );
    }

    #[test]
    fn equivalence_div_zero_caught() {
        // const/4 v0, 1; const/4 v1, 0; div-int v0, v0, v1; return v0
        // handler: move-exception v0; const/4 v0, -1; return v0
        let mut c = code(
            vec![
                0x1012, 0x0112, 0x0093, 0x0100, 0x000f, 0x000d, 0xf012, 0x000f,
            ],
            2,
            0,
        );
        c.tries = vec![TryItem {
            start_addr: 2,
            insn_count: 2,
            handler_off: 0,
        }];
        c.handlers = vec![CatchHandler {
            offset: 0,
            pairs: vec![],
            catch_all_addr: Some(5),
        }];
        assert_eq!(run(c, &[], "I", &[]), RefValue::I32(-1));
    }

    fn decode_b64(encoded: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        let (mut acc, mut nbits) = (0u32, 0u32);
        for c in encoded.bytes().filter(|b| !b.is_ascii_whitespace()) {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => break,
                _ => panic!("bad base64"),
            };
            acc = (acc << 6) | u32::from(v);
            nbits += 6;
            if nbits >= 8 {
                nbits -= 8;
                bytes.push((acc >> nbits) as u8);
            }
        }
        bytes
    }

    /// Real dx-produced fixture (source in
    /// `test_fixtures/vmp_fixture.java.txt`, javac --release 8 +
    /// dx --min-sdk-version=26): every eligible method must lower,
    /// pass IR wire validation, and emit; pure scalar methods
    /// execute on the host reference executor and match the JVM
    /// results for the same inputs. Object/field/invoke/array
    /// methods are covered by lowering+validation here and by
    /// the C++ mock-JNI tests on the interpreter side.
    #[test]
    fn equivalence_real_dx_fixture() {
        use crate::extractor::Symbols as _;
        use crate::model::DexFile;
        use crate::rules::check_eligibility;
        let bytes = decode_b64(include_str!("test_fixtures/vmp_fixture.b64.txt"));
        let dex = DexFile::parse(&bytes).unwrap();
        let mut lowered = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        for (ci, class_def) in dex.class_defs.iter().enumerate() {
            let Some(data) = &dex.class_data[ci] else {
                continue;
            };
            let class_desc = dex
                .type_descriptor(class_def.class_idx)
                .unwrap()
                .to_string();
            for encoded in data.direct_methods.iter().chain(&data.virtual_methods) {
                let sig = dex.method(encoded.method_idx).unwrap();
                if check_eligibility(&sig.name, encoded.access_flags, encoded.code.as_ref())
                    .is_err()
                {
                    skipped.push(sig.name.clone());
                    continue;
                }
                let signature = Signature {
                    is_static: encoded.access_flags & 0x0008 != 0,
                    is_synchronized: encoded.access_flags & 0x0002_0020 != 0,
                    this_descriptor: Some(class_desc.clone()),
                    params: sig.params.clone(),
                    return_descriptor: sig.return_descriptor.clone(),
                };
                match lower_method(encoded.code.as_ref().unwrap(), &signature, &dex) {
                    Ok(m) => {
                        names.push(sig.name.clone());
                        lowered.push(m);
                    }
                    Err(e) => skipped.push(format!("{}:{e}", sig.name)),
                }
            }
        }
        // Constructors/clinit, the abstract interface method, the
        // synchronized method, and the lambda (invoke-custom) are
        // the only expected skips.
        assert!(
            skipped.iter().all(|s| s.starts_with("<init>")
                || s.starts_with("<clinit>")
                || s.starts_with("greet")
                || s.starts_with("monitor")
                || s.starts_with("lambdaUse")),
            "unexpected skips: {skipped:?}"
        );
        assert!(lowered.len() >= 20, "lowered {} methods", lowered.len());
        let perm = OpcodePermutation::from_seed(1234);
        let sections = emit_sections(&lowered, &dex, &perm).unwrap();
        let run_named = |name: &str, args: &[RefValue]| -> RefValue {
            let id = names.iter().position(|n| n == name).unwrap();
            execute(&sections.methods, &sections.pools, &perm, id, args)
                .unwrap_or_else(|e| panic!("{name} id={id} err={e} ir={:?}", lowered[id].instrs))
        };
        assert_eq!(
            run_named("arith", &[RefValue::I32(10), RefValue::I32(3)]),
            RefValue::I32(111)
        );
        assert_eq!(
            run_named("arithL", &[RefValue::I64(100), RefValue::I64(7)]),
            RefValue::I64(-112)
        );
        assert_eq!(
            run_named("arithF", &[RefValue::F32(1.5), RefValue::F32(0.5)]),
            RefValue::I32(1_076_887_552)
        );
        assert_eq!(
            run_named("arithD", &[RefValue::F64(1.5), RefValue::F64(0.5)]),
            RefValue::I64(4_613_374_868_287_651_840)
        );
        assert_eq!(
            run_named(
                "casts",
                &[
                    RefValue::I32(65),
                    RefValue::I64(1000),
                    RefValue::F32(2.5),
                    RefValue::F64(3.5)
                ]
            ),
            RefValue::I32(3405)
        );
        assert_eq!(
            run_named(
                "cmps",
                &[
                    RefValue::I64(1),
                    RefValue::I64(2),
                    RefValue::F32(1.0),
                    RefValue::F32(2.0),
                    RefValue::F64(3.0),
                    RefValue::F64(2.0)
                ]
            ),
            RefValue::I32(457)
        );
        assert_eq!(
            run_named("switchPacked", &[RefValue::I32(2)]),
            RefValue::I32(12)
        );
        assert_eq!(
            run_named("switchSparse", &[RefValue::I32(7)]),
            RefValue::I32(2)
        );
        assert_eq!(
            run_named("tryCatch", &[RefValue::I32(0)]),
            RefValue::I32(-1)
        );
        assert_eq!(
            run_named("tryCatch", &[RefValue::I32(4)]),
            RefValue::I32(25)
        );
        assert_eq!(
            run_named("highRegs", &[RefValue::I32(1)]),
            RefValue::I32(350)
        );
        // Loop family: for/while/do-while/nested/break/continue,
        // long counter, float accumulation bounded by a float
        // compare. Expected values from the JVM.
        assert_eq!(run_named("loops", &[RefValue::I32(5)]), RefValue::I32(400));
        assert_eq!(run_named("loops", &[RefValue::I32(0)]), RefValue::I32(384));
        assert_eq!(
            run_named("loopsLong", &[RefValue::I64(10)]),
            RefValue::I64(110)
        );
        assert_eq!(
            run_named("loopsFloat", &[RefValue::F32(3.0)]),
            RefValue::I32(6012)
        );
        assert_eq!(
            run_named("loopsFloat", &[RefValue::F32(0.0)]),
            RefValue::I32(0)
        );
    }

    /// Lower every method with a body (including `<init>`/`<clinit>`,
    /// which production eligibility skips but the reference world
    /// needs for object construction) and build a world over the
    /// emitted sections. Returns the world and the names that
    /// failed to lower (expected: monitor/invoke-custom methods).
    fn build_world(b64: &str) -> (RefWorld, Vec<String>) {
        use crate::model::DexFile;
        let bytes = decode_b64(b64);
        let dex = DexFile::parse(&bytes).unwrap();
        let mut lowered = Vec::new();
        let mut index: Vec<(String, String, String)> = Vec::new();
        let mut failed = Vec::new();
        for (ci, class_def) in dex.class_defs.iter().enumerate() {
            let Some(data) = &dex.class_data[ci] else {
                continue;
            };
            let class_desc = dex
                .type_descriptor(class_def.class_idx)
                .unwrap()
                .to_string();
            for encoded in data.direct_methods.iter().chain(&data.virtual_methods) {
                let Some(code) = &encoded.code else { continue };
                let sig = dex.method(encoded.method_idx).unwrap();
                let signature = Signature {
                    is_static: encoded.access_flags & 0x0008 != 0,
                    is_synchronized: encoded.access_flags & 0x0002_0020 != 0,
                    this_descriptor: Some(class_desc.clone()),
                    params: sig.params.clone(),
                    return_descriptor: sig.return_descriptor.clone(),
                };
                match lower_method(code, &signature, &dex) {
                    Ok(m) => {
                        index.push((
                            class_desc.clone(),
                            sig.name.clone(),
                            format!("({}){}", sig.params.concat(), sig.return_descriptor),
                        ));
                        lowered.push(m);
                    }
                    Err(_) => failed.push(sig.name.clone()),
                }
            }
        }
        let perm = OpcodePermutation::from_seed(777);
        let sections = emit_sections(&lowered, &dex, &perm).unwrap();
        let world = RefWorld::from_dex(&dex, &sections.methods, &sections.pools, &perm, &index);
        (world, failed)
    }

    fn call(
        world: &mut RefWorld,
        owner: &str,
        name: &str,
        desc: &str,
        args: &[RefValue],
    ) -> RefValue {
        world
            .call_named(owner, name, desc, args)
            .unwrap_or_else(|e| panic!("{owner}->{name}{desc}: {e}"))
    }

    fn call_render(
        world: &mut RefWorld,
        owner: &str,
        name: &str,
        desc: &str,
        args: &[RefValue],
    ) -> String {
        let value = call(world, owner, name, desc, args);
        world.render(&value)
    }

    // Expected values below were captured by running the fixture
    // sources on OpenJDK 21.0.12.1 (see the .java.txt headers);
    // they are the original-DEX semantics the lowered+emitted
    // bytecode must reproduce.

    #[test]
    fn equivalence_object_fixture1() {
        let (mut world, failed) = build_world(include_str!("test_fixtures/vmp_fixture.b64.txt"));
        // lambdaUse: invoke-custom remains unsupported. The
        // synchronized method compiles to monitor-enter/exit and
        // now lowers like any other method.
        assert!(
            failed.iter().all(|n| n == "lambdaUse"),
            "unexpected lowering failures: {failed:?}"
        );
        let f = world.construct("Lx/Fixture;").unwrap();
        // fields(): instance+static iget/iput/sget/sput incl. long,
        // double, String; side effects checked on statics.
        assert_eq!(
            call(&mut world, "Lx/Fixture;", "fields", "(Lx/Fixture;)I", &[f]),
            RefValue::I32(32)
        );
        assert_eq!(world.render_static("Lx/Fixture;", "si", "I"), "4");
        assert_eq!(world.render_static("Lx/Fixture;", "sl", "J"), "7");
        assert_eq!(
            world.render_static("Lx/Fixture;", "ss", "Ljava/lang/String;"),
            "sx"
        );
        assert_eq!(
            call(
                &mut world,
                "Lx/Fixture;",
                "arrays",
                "(I)I",
                &[RefValue::I32(3)]
            ),
            RefValue::I32(579)
        );
        let yo = world.alloc_string("yo");
        assert_eq!(
            call_render(
                &mut world,
                "Lx/Fixture;",
                "objects",
                "(Ljava/lang/Object;)Ljava/lang/String;",
                &[yo]
            ),
            "xyomade42Stringintint[]"
        );
        assert_eq!(
            call_render(
                &mut world,
                "Lx/Fixture;",
                "objects",
                "(Ljava/lang/Object;)Ljava/lang/String;",
                &[RefValue::Null]
            ),
            "xnomade42Stringintint[]"
        );
        assert_eq!(
            call_render(
                &mut world,
                "Lx/Fixture;",
                "tryFinally",
                "(I)Ljava/lang/String;",
                &[RefValue::I32(3)]
            ),
            "3."
        );
        assert_eq!(
            call_render(
                &mut world,
                "Lx/Fixture;",
                "tryFinally",
                "(I)Ljava/lang/String;",
                &[RefValue::I32(-2)]
            ),
            "-2!."
        );
        assert_eq!(
            call(&mut world, "Lx/Fixture;", "callWide", "()J", &[]),
            RefValue::I64(55)
        );
        assert_eq!(
            call(&mut world, "Lx/Fixture;", "callMany", "()I", &[]),
            RefValue::I32(36)
        );
        assert_eq!(
            call_render(
                &mut world,
                "Lx/Fixture;",
                "columns",
                "()[Ljava/lang/String;",
                &[]
            ),
            "[a, b, c]"
        );
        assert_eq!(
            call_render(
                &mut world,
                "Lx/Fixture;",
                "getCols",
                "()[Ljava/lang/String;",
                &[]
            ),
            "[a, b, c]"
        );
        // branches(): object identity/null branches + loops. Fresh
        // world state: ss == "sx" after fields() above, matching
        // the JVM capture order.
        assert_eq!(
            call(
                &mut world,
                "Lx/Fixture;",
                "branches",
                "(ILjava/lang/Object;)I",
                &[RefValue::I32(3), RefValue::Null]
            ),
            RefValue::I32(604)
        );
        let arr = world.alloc_array("I", &[RefValue::I32(1)]);
        assert_eq!(
            call(&mut world, "Lx/Fixture;", "voidMethod", "([I)V", &[arr]),
            RefValue::Void
        );
        assert_eq!(world.render(&arr), "[99]");
        assert_eq!(
            call(
                &mut world,
                "Lx/Fixture;",
                "instanceWide",
                "(JD)I",
                &[f, RefValue::I64(10), RefValue::F64(2.5)]
            ),
            RefValue::I32(23)
        );
    }

    #[test]
    fn equivalence_fields_fixture2() {
        let (mut world, failed) = build_world(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        assert!(
            failed.iter().all(|n| n.starts_with("sync")),
            "unexpected lowering failures: {failed:?}"
        );
        // float/double bit-pattern round trip through instance and
        // static fields and arrays (NaN payload, -0.0).
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "fieldBits", "()I", &[]),
            RefValue::I32(63)
        );
        // All field kinds, instance + static, constructor init.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "fieldKinds", "()I", &[]),
            RefValue::I32(527)
        );
        // Null receiver iget/iput route to NPE handler.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "fieldNull", "()I", &[]),
            RefValue::I32(3)
        );
    }

    #[test]
    fn equivalence_invokes_fixture2() {
        // The /range forms must actually be present in the fixture
        // bytecode, otherwise this test would not exercise them.
        use crate::model::DexFile;
        let bytes = decode_b64(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        let dex = DexFile::parse(&bytes).unwrap();
        let mut opcodes = Vec::new();
        for (ci, _) in dex.class_defs.iter().enumerate() {
            let Some(data) = &dex.class_data[ci] else {
                continue;
            };
            for encoded in data.direct_methods.iter().chain(&data.virtual_methods) {
                let sig = dex.method(encoded.method_idx).unwrap();
                if sig.name == "callRange" {
                    let code = encoded.code.as_ref().unwrap();
                    opcodes = crate::opcode::scan(&code.insns)
                        .unwrap()
                        .iter()
                        .map(|i| i.opcode)
                        .collect();
                }
            }
        }
        assert!(
            opcodes.contains(&0x77),
            "invoke-static/range missing: {opcodes:02x?}"
        );
        assert!(
            opcodes.contains(&0x74),
            "invoke-virtual/range missing: {opcodes:02x?}"
        );

        let (mut world, _) = build_world(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        // virtual + interface (incl. default method) + super +
        // direct (private) + static in one sum.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "invokes", "()I", &[]),
            RefValue::I32(1337)
        );
        // /range with wide parameters (long/double) and many args.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "callRange", "()J", &[]),
            RefValue::I64(205)
        );
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "invokeNull", "()I", &[]),
            RefValue::I32(7)
        );
    }

    #[test]
    fn equivalence_arrays_fixture2() {
        let (mut world, _) = build_world(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        // aget/aput for every element kind + array-length.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "arrayKinds", "()I", &[]),
            RefValue::I32(-538)
        );
        // filled-new-array (variables, object elements) and
        // fill-array-data (literal arrays of every width).
        assert_eq!(
            call(
                &mut world,
                "Ly/Fixture2;",
                "filledArrays",
                "(II)I",
                &[RefValue::I32(3), RefValue::I32(4)]
            ),
            RefValue::I32(-1530)
        );
        // Out-of-bounds aget/aput, negative size, null length,
        // ArrayStoreException, multi-dimensional arrays.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "arrayFaults", "()I", &[]),
            RefValue::I32(45)
        );
    }

    #[test]
    fn equivalence_strings_fixture2() {
        let (mut world, _) = build_world(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        assert_eq!(
            call_render(
                &mut world,
                "Ly/Fixture2;",
                "stringOps",
                "(I)Ljava/lang/String;",
                &[RefValue::I32(7)]
            ),
            "hello-7-1.5|5eeltruefalsemade142"
        );
        // Literal identity + intern identity + equals: the JVM
        // expectation is 7 and interned const-string must match.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "stringIdentity", "()I", &[]),
            RefValue::I32(7)
        );
    }

    #[test]
    fn equivalence_exceptions_fixture2() {
        let (mut world, _) = build_world(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        // Multi-catch order: specific before general, custom type.
        for (which, expected) in [(0, 1), (1, 4), (2, 3), (3, 0)] {
            assert_eq!(
                call(
                    &mut world,
                    "Ly/Fixture2;",
                    "multiCatch",
                    "(I)I",
                    &[RefValue::I32(which)]
                ),
                RefValue::I32(expected),
                "multiCatch({which})"
            );
        }
        // Nested try/finally on normal, caught, and return paths.
        for (which, expected) in [(0, "abfdg"), (1, "acfdg"), (2, "ar")] {
            assert_eq!(
                call_render(
                    &mut world,
                    "Ly/Fixture2;",
                    "nestedFinally",
                    "(I)Ljava/lang/String;",
                    &[RefValue::I32(which)]
                ),
                expected,
                "nestedFinally({which})"
            );
        }
        // catch-all including Error.
        assert_eq!(
            call(
                &mut world,
                "Ly/Fixture2;",
                "catchAll",
                "(I)I",
                &[RefValue::I32(0)]
            ),
            RefValue::I32(-1)
        );
        assert_eq!(
            call(
                &mut world,
                "Ly/Fixture2;",
                "catchAll",
                "(I)I",
                &[RefValue::I32(2)]
            ),
            RefValue::I32(50)
        );
        // Synthetic fault routing: div-by-zero, NPE, ClassCast,
        // AIOOBE, NegativeArraySize each to its specific handler.
        for which in 0..5 {
            assert_eq!(
                call(
                    &mut world,
                    "Ly/Fixture2;",
                    "faultRouting",
                    "(I)I",
                    &[RefValue::I32(which)]
                ),
                RefValue::I32(which + 1),
                "faultRouting({which})"
            );
        }
        // Uncaught exception propagates with its class.
        assert_eq!(
            world.call_named("Ly/Fixture2;", "uncaught", "()I", &[]),
            Err(RefError::Thrown("Ljava/lang/IllegalStateException;".into()))
        );
    }

    #[test]
    fn equivalence_wide_float_and_casts_fixture2() {
        let (mut world, _) = build_world(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        // NaN comparisons, -0.0, saturating conversions,
        // INT_MIN / -1, shift masking, narrowing casts, overflow
        // to infinity. JVM-captured sum.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "wideFloat", "()J", &[]),
            RefValue::I64(65528)
        );
        // instanceof/check-cast over class, interface, array, and
        // null operands; failing cast routes to handler.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "castOps", "()I", &[]),
            RefValue::I32(895)
        );
    }

    #[test]
    fn equivalence_ui_patterns_fixture2() {
        // UI-shaped patterns whose silent misbehavior (no crash,
        // wrong state) is the failure mode that matters on
        // device: listener/interface callbacks, synchronized
        // state updates, switch state machines with fault
        // routing, and string identity keys. Expected values are
        // JVM runs of the fixture source.
        let (mut world, failed) = build_world(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        assert!(
            failed.is_empty(),
            "all fixture2 methods must lower: {failed:?}"
        );
        // Interface callback dispatch (virtual + default method).
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "invokes", "()I", &[]),
            RefValue::I32(1337)
        );
        // Synchronized method/block, instance and static.
        let f = world.construct("Ly/Fixture2;").unwrap();
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "syncMethod", "()I", &[f]),
            RefValue::I32(6)
        );
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "syncBlock", "()I", &[f]),
            RefValue::I32(7)
        );
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "syncStatic", "()I", &[]),
            RefValue::I32(12)
        );
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "syncBlockStatic", "()I", &[]),
            RefValue::I32(13)
        );
        // Switch state machine: every fault kind routes to its
        // handler, default falls through.
        for (which, expected) in [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 0)] {
            assert_eq!(
                call(
                    &mut world,
                    "Ly/Fixture2;",
                    "faultRouting",
                    "(I)I",
                    &[RefValue::I32(which)]
                ),
                RefValue::I32(expected),
                "faultRouting({which})"
            );
        }
        // String identity as a state/key comparison.
        assert_eq!(
            call(&mut world, "Ly/Fixture2;", "stringIdentity", "()I", &[]),
            RefValue::I32(7)
        );
    }

    #[test]
    fn sync_eligibility_lock_fixture2() {
        use crate::model::DexFile;
        use crate::rules::check_eligibility;
        let bytes = decode_b64(include_str!("test_fixtures/vmp_fixture2.b64.txt"));
        let dex = DexFile::parse(&bytes).unwrap();
        let mut seen = std::collections::HashMap::new();
        for (ci, _) in dex.class_defs.iter().enumerate() {
            let Some(data) = &dex.class_data[ci] else {
                continue;
            };
            for encoded in data.direct_methods.iter().chain(&data.virtual_methods) {
                let sig = dex.method(encoded.method_idx).unwrap();
                let has_monitor = encoded.code.as_ref().is_some_and(|code| {
                    crate::opcode::scan(&code.insns)
                        .map(|insns| insns.iter().any(|i| i.opcode == 0x1d || i.opcode == 0x1e))
                        .unwrap_or(false)
                });
                seen.insert(
                    sig.name.clone(),
                    (
                        encoded.access_flags,
                        has_monitor,
                        check_eligibility(&sig.name, encoded.access_flags, encoded.code.as_ref()),
                    ),
                );
            }
        }
        const ACC_SYNCHRONIZED: u32 = 0x0020;
        // D8 (like dx) compiles synchronized methods to
        // monitor-enter/exit blocks and clears ACC_SYNCHRONIZED,
        // so method-level and block-level synchronized forms are
        // indistinguishable in the DEX. Monitor ops are supported
        // end to end (lowering, emit, interpreter), so all four
        // forms are eligible for virtualization.
        for name in ["syncMethod", "syncStatic", "syncBlock", "syncBlockStatic"] {
            let (flags, has_monitor, eligibility) = seen[name];
            assert!(has_monitor, "{name} expected monitor ops in D8 output");
            assert_eq!(flags & ACC_SYNCHRONIZED, 0, "{name} flag form changed");
            assert_eq!(
                eligibility,
                Ok(()),
                "{name} must be eligible with monitor support"
            );
        }
    }
}
