//! Dalvik stub generation for extracted methods (`docs/shield-dex.md` §6).
//!
//! A stub keeps the original method signature and access flags in
//! `class_data_item`; only its `code_item` is replaced. Scalar
//! arguments travel unboxed as raw `long` bit patterns (float bits
//! in the low 32 bits, via `Float.floatToRawIntBits` /
//! `Double.doubleToRawLongBits`) and references travel directly,
//! in three tiers by parameter shape:
//!
//! - Tier 0 (`exec0{V,J,L}`, 2 work registers): no parameters.
//! - Tier 1 (`execFast{V,J,L}`, 12 work registers): at most four
//!   scalars and two references, passed in registers with
//!   `invoke-static/range`; zero heap allocation.
//! - Tier 2 (`execArr{V,J,L}`, 7 work registers): a `long[]` for
//!   scalars and an `Object[]` for references, each allocated only
//!   when that parameter class is non-empty (otherwise `null`).
//!
//! The return channel is `V` (void), `J` (every scalar return kind
//! as a normalized `long` bit pattern, re-narrowed by the stub:
//! `and-int/lit8` for boolean, `int-to-byte/char/short` for the
//! narrow integers, bit-conversion calls for float/double), or
//! `L` (reference, `check-cast` unless the return type is
//! `Ljava/lang/Object;`).
//!
//! This module only emits bytecode. Resolving or injecting the
//! bridge symbols belongs to the remapping pass, which supplies
//! the final indices through [`BridgeSymbols`] and selects the
//! symbols a DEX actually references through [`BridgeNeeds`].

use std::fmt;

use crate::model::CodeItem;

/// Primitive/reference classification of one descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Void,
    Boolean,
    Byte,
    Char,
    Short,
    Int,
    Long,
    Float,
    Double,
    Object,
}

impl Kind {
    fn parse(descriptor: &str, allow_void: bool) -> Result<Self, StubError> {
        Ok(match descriptor {
            "V" if allow_void => Self::Void,
            "Z" => Self::Boolean,
            "B" => Self::Byte,
            "C" => Self::Char,
            "S" => Self::Short,
            "I" => Self::Int,
            "J" => Self::Long,
            "F" => Self::Float,
            "D" => Self::Double,
            _ if is_reference_descriptor(descriptor) => Self::Object,
            _ => {
                return Err(StubError::BadDescriptor {
                    descriptor: descriptor.to_string(),
                })
            }
        })
    }

    fn slots(self) -> u16 {
        match self {
            Self::Long | Self::Double => 2,
            Self::Void => 0,
            _ => 1,
        }
    }

    fn is_scalar(self) -> bool {
        !matches!(self, Self::Void | Self::Object)
    }

    /// Return channel index: 0 = `V`, 1 = `J`, 2 = `L`.
    fn channel(self) -> usize {
        match self {
            Self::Void => 0,
            Self::Object => 2,
            _ => 1,
        }
    }
}

fn is_reference_descriptor(descriptor: &str) -> bool {
    if let Some(rest) = descriptor.strip_prefix('[') {
        return !rest.is_empty()
            && (matches!(rest, "Z" | "B" | "C" | "S" | "I" | "J" | "F" | "D")
                || is_reference_descriptor(rest));
    }
    descriptor.len() > 2
        && descriptor.starts_with('L')
        && descriptor.ends_with(';')
        && !descriptor[1..descriptor.len() - 1].contains(['.', ';', '['])
}

/// Bridge tier for a parameter shape: 0 = parameterless,
/// 1 = register fast path, 2 = array path.
fn tier_of(scalar_count: usize, ref_count: usize) -> usize {
    if scalar_count == 0 && ref_count == 0 {
        0
    } else if scalar_count <= 4 && ref_count <= 2 {
        1
    } else {
        2
    }
}

fn is_scalar_descriptor(descriptor: &str) -> bool {
    matches!(descriptor, "Z" | "B" | "C" | "S" | "I" | "J" | "F" | "D")
}

/// Final DEX indices for the symbols a stub references. Each
/// `exec*_methods` array is ordered by return channel `[V, J, L]`.
/// Slots a DEX's stubs do not reference are left as 0 by the
/// remapping pass and are never emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeSymbols {
    pub long_array_type: u32,
    pub object_array_type: u32,
    pub exec0_methods: [u32; 3],
    pub exec_fast_methods: [u32; 3],
    pub exec_arr_methods: [u32; 3],
    pub float_to_raw_int_bits: u32,
    pub int_bits_to_float: u32,
    pub double_to_raw_long_bits: u32,
    pub long_bits_to_double: u32,
}

impl BridgeSymbols {
    fn exec_method(&self, tier: usize, channel: usize) -> u32 {
        match tier {
            0 => self.exec0_methods[channel],
            1 => self.exec_fast_methods[channel],
            _ => self.exec_arr_methods[channel],
        }
    }
}

/// Which bridge contract symbols a set of method signatures
/// references. The full contract is 13 methods (9 `exec*` plus
/// the four `Float`/`Double` bit conversions) and 5 types
/// (`VmpRuntime`, `[J`, `[Ljava/lang/Object;`, `Float`, `Double`);
/// a DEX near the 64K table limit only injects the subset its
/// stubs use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeNeeds {
    pub exec0: [bool; 3],
    pub exec_fast: [bool; 3],
    pub exec_arr: [bool; 3],
    pub float_to_raw_int_bits: bool,
    pub int_bits_to_float: bool,
    pub double_to_raw_long_bits: bool,
    pub long_bits_to_double: bool,
    pub long_array: bool,
    pub object_array: bool,
}

/// One bridge contract method, identified by descriptors.
pub(crate) struct BridgeMethodSpec {
    pub class_descriptor: String,
    pub name: &'static str,
    pub return_descriptor: &'static str,
    pub parameter_descriptors: Vec<&'static str>,
}

impl BridgeNeeds {
    pub fn full() -> Self {
        Self {
            exec0: [true; 3],
            exec_fast: [true; 3],
            exec_arr: [true; 3],
            float_to_raw_int_bits: true,
            int_bits_to_float: true,
            double_to_raw_long_bits: true,
            long_bits_to_double: true,
            long_array: true,
            object_array: true,
        }
    }

    /// Needs for parallel slices: `return_descriptors[i]` is the
    /// return descriptor of the method whose parameter descriptors
    /// are `method_params[i]`.
    pub fn for_signatures(return_descriptors: &[&str], method_params: &[&[&str]]) -> Self {
        let mut needs = Self::default();
        for (return_descriptor, params) in return_descriptors.iter().zip(method_params) {
            let scalar_count = params.iter().filter(|d| is_scalar_descriptor(d)).count();
            let ref_count = params.len() - scalar_count;
            let tier = tier_of(scalar_count, ref_count);
            let channel = match *return_descriptor {
                "V" => 0,
                d if is_scalar_descriptor(d) => 1,
                _ => 2,
            };
            match tier {
                0 => needs.exec0[channel] = true,
                1 => needs.exec_fast[channel] = true,
                _ => needs.exec_arr[channel] = true,
            }
            if tier > 0 {
                if params.contains(&"F") {
                    needs.float_to_raw_int_bits = true;
                }
                if params.contains(&"D") {
                    needs.double_to_raw_long_bits = true;
                }
            }
            if tier == 2 {
                needs.long_array |= scalar_count > 0;
                needs.object_array |= ref_count > 0;
            }
            match *return_descriptor {
                "F" => needs.int_bits_to_float = true,
                "D" => needs.long_bits_to_double = true,
                _ => {}
            }
        }
        needs
    }

    fn any_exec(&self) -> bool {
        self.exec0
            .iter()
            .chain(&self.exec_fast)
            .chain(&self.exec_arr)
            .any(|b| *b)
    }

    /// The contract methods this needs set references, in a fixed
    /// order. Shared by symbol injection (`remap`) and the 64K
    /// capacity estimate (`rules`) so the two cannot drift.
    pub(crate) fn methods(&self, bridge_descriptor: &str) -> Vec<BridgeMethodSpec> {
        let mut out = Vec::new();
        let tiers: [(&[bool; 3], [&str; 3], Vec<&str>); 3] = [
            (
                &self.exec0,
                ["exec0V", "exec0J", "exec0L"],
                vec!["I", "Ljava/lang/Object;"],
            ),
            (
                &self.exec_fast,
                ["execFastV", "execFastJ", "execFastL"],
                vec![
                    "I",
                    "Ljava/lang/Object;",
                    "J",
                    "J",
                    "J",
                    "J",
                    "Ljava/lang/Object;",
                    "Ljava/lang/Object;",
                ],
            ),
            (
                &self.exec_arr,
                ["execArrV", "execArrJ", "execArrL"],
                vec!["I", "Ljava/lang/Object;", "[J", "[Ljava/lang/Object;"],
            ),
        ];
        for (selected, names, params) in tiers {
            for (channel, name) in names.into_iter().enumerate() {
                if !selected[channel] {
                    continue;
                }
                out.push(BridgeMethodSpec {
                    class_descriptor: bridge_descriptor.to_string(),
                    name,
                    return_descriptor: ["V", "J", "Ljava/lang/Object;"][channel],
                    parameter_descriptors: params.clone(),
                });
            }
        }
        let conversions: [(bool, &str, &str, &str, &str); 4] = [
            (
                self.float_to_raw_int_bits,
                "Ljava/lang/Float;",
                "floatToRawIntBits",
                "I",
                "F",
            ),
            (
                self.int_bits_to_float,
                "Ljava/lang/Float;",
                "intBitsToFloat",
                "F",
                "I",
            ),
            (
                self.double_to_raw_long_bits,
                "Ljava/lang/Double;",
                "doubleToRawLongBits",
                "J",
                "D",
            ),
            (
                self.long_bits_to_double,
                "Ljava/lang/Double;",
                "longBitsToDouble",
                "D",
                "J",
            ),
        ];
        for (selected, class, name, ret, param) in conversions {
            if !selected {
                continue;
            }
            out.push(BridgeMethodSpec {
                class_descriptor: class.to_string(),
                name,
                return_descriptor: ret,
                parameter_descriptors: vec![param],
            });
        }
        out
    }

    /// The contract types this needs set references (subset of the
    /// five contract types). Method dependencies imply most of
    /// these in the remapping pass; listing them keeps the
    /// injected set explicit.
    pub(crate) fn types(&self, bridge_descriptor: &str) -> Vec<String> {
        let mut out = Vec::new();
        if self.any_exec() {
            out.push(bridge_descriptor.to_string());
        }
        if self.long_array {
            out.push("[J".to_string());
        }
        if self.object_array {
            out.push("[Ljava/lang/Object;".to_string());
        }
        if self.float_to_raw_int_bits || self.int_bits_to_float {
            out.push("Ljava/lang/Float;".to_string());
        }
        if self.double_to_raw_long_bits || self.long_bits_to_double {
            out.push("Ljava/lang/Double;".to_string());
        }
        out
    }
}

/// Inputs needed to generate one extracted-method stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubSpec {
    /// Global VMP method identifier passed as the first bridge argument.
    pub method_id: u32,
    pub is_static: bool,
    /// Parameter descriptors in declaration order, excluding `this`.
    pub parameters: Vec<String>,
    pub return_descriptor: String,
    /// Type index of the return descriptor. Required for reference
    /// returns other than `Ljava/lang/Object;`, where the stub must emit
    /// `check-cast`; ignored otherwise.
    pub return_type_idx: Option<u32>,
}

/// Why stub generation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubError {
    BadDescriptor { descriptor: String },
    MissingReturnTypeIndex,
    IndexTooLarge { index: u32 },
    TooManyRegisters { ins_size: u32 },
    TooManyArguments { count: usize },
}

impl fmt::Display for StubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadDescriptor { descriptor } => {
                write!(f, "invalid type descriptor {descriptor:?}")
            }
            Self::MissingReturnTypeIndex => {
                write!(f, "reference return requires a return type index")
            }
            Self::IndexTooLarge { index } => {
                write!(f, "DEX index {index} does not fit a 16-bit operand")
            }
            Self::TooManyRegisters { ins_size } => {
                write!(f, "stub input size {ins_size} exceeds register limits")
            }
            Self::TooManyArguments { count } => {
                write!(f, "stub argument count {count} exceeds encoding limits")
            }
        }
    }
}

impl std::error::Error for StubError {}

fn checked_index(index: u32) -> Result<u16, StubError> {
    u16::try_from(index).map_err(|_| StubError::IndexTooLarge { index })
}

fn push_const_i32(insns: &mut Vec<u16>, reg: u8, value: i32) {
    // const vAA, #+BBBBBBBB (31i). A fixed-width form keeps layout
    // independent of the assigned method identifier.
    insns.push(0x0014 | (u16::from(reg) << 8));
    insns.push((value as u32 & 0xffff) as u16);
    insns.push(((value as u32) >> 16) as u16);
}

fn push_const_small(insns: &mut Vec<u16>, reg: u8, value: u32) {
    if value <= 7 {
        // const/4 vA, #+B (11n)
        insns.push(0x0012 | (u16::from(reg) << 8) | ((value as u16) << 12));
    } else {
        // const/16 vAA, #+BBBB (21s)
        insns.push(0x0013 | (u16::from(reg) << 8));
        insns.push(value as u16);
    }
}

fn push_const16(insns: &mut Vec<u16>, reg: u8, value: u32) {
    // const/16 vAA, #+BBBB (21s)
    insns.push(0x0013 | (u16::from(reg) << 8));
    insns.push(value as u16);
}

fn push_const_null(insns: &mut Vec<u16>, reg: u8) {
    insns.push(0x0012 | (u16::from(reg) << 8));
}

fn push_const_wide_zero(insns: &mut Vec<u16>, reg: u8) {
    // const-wide/16 vAA, #+BBBB (21s)
    insns.push(0x0016 | (u16::from(reg) << 8));
    insns.push(0);
}

fn push_move_from16(insns: &mut Vec<u16>, opcode: u8, dst: u8, src: u16) {
    // move*/from16 vAA, vBBBB (22x)
    insns.push(u16::from(opcode) | (u16::from(dst) << 8));
    insns.push(src);
}

fn push_unary_same(insns: &mut Vec<u16>, opcode: u8, reg: u8) {
    // op vA, vA (12x): B|A|op with A == B == reg.
    insns.push(u16::from(opcode) | (u16::from(reg) << 8) | (u16::from(reg) << 12));
}

fn push_invoke_static(insns: &mut Vec<u16>, method_idx: u32, regs: &[u8]) -> Result<(), StubError> {
    debug_assert!(regs.len() <= 5);
    let mut packed = 0u16;
    for (i, reg) in regs.iter().enumerate().take(4) {
        packed |= u16::from(*reg) << (4 * i);
    }
    // invoke-static {vC, vD, vE, vF, vG}, meth@BBBB (35c):
    // unit 0 = A|G|op (A = arg count, G = 5th arg when A == 5),
    // unit 2 = F|E|D|C.
    let fifth = if regs.len() == 5 { regs[4] } else { 0 };
    insns.push(0x0071 | ((regs.len() as u16) << 12) | (u16::from(fifth) << 8));
    insns.push(checked_index(method_idx)?);
    insns.push(packed);
    Ok(())
}

fn push_invoke_static_range(
    insns: &mut Vec<u16>,
    method_idx: u32,
    first_reg: u16,
    count: u16,
) -> Result<(), StubError> {
    // invoke-static/range {vCCCC .. v(CCCC+AA-1)}, meth@BBBB (3rc)
    insns.push(0x0077 | (count << 8));
    insns.push(checked_index(method_idx)?);
    insns.push(first_reg);
    Ok(())
}

/// Pack one scalar parameter from `param_reg` into the wide slot
/// at `dst` (Tier 1 slot or the Tier 2 `v4, v5` staging pair).
/// Narrow integers sign-extend through `int-to-long`; float and
/// double go through their raw-bit conversions so NaN payloads
/// and signed zero survive.
fn push_pack_scalar(
    insns: &mut Vec<u16>,
    kind: Kind,
    dst: u8,
    param_reg: u16,
    symbols: &BridgeSymbols,
) -> Result<(), StubError> {
    match kind {
        Kind::Long => push_move_from16(insns, 0x05, dst, param_reg),
        Kind::Double => {
            push_move_from16(insns, 0x05, dst, param_reg);
            push_invoke_static(insns, symbols.double_to_raw_long_bits, &[dst, dst + 1])?;
            insns.push(0x000b | (u16::from(dst) << 8)); // move-result-wide
        }
        Kind::Float => {
            push_move_from16(insns, 0x02, dst, param_reg);
            push_invoke_static(insns, symbols.float_to_raw_int_bits, &[dst])?;
            insns.push(0x000a | (u16::from(dst) << 8)); // move-result
            push_unary_same(insns, 0x81, dst); // int-to-long
        }
        _ => {
            push_move_from16(insns, 0x02, dst, param_reg);
            push_unary_same(insns, 0x81, dst); // int-to-long
        }
    }
    Ok(())
}

/// Decode the bridge return channel in `v0` (and `v1` for wide
/// results) into the method's declared return type.
fn push_return_decode(
    insns: &mut Vec<u16>,
    spec: &StubSpec,
    return_kind: Kind,
    symbols: &BridgeSymbols,
) -> Result<(), StubError> {
    match return_kind {
        Kind::Void => insns.push(0x000e), // return-void
        Kind::Object => {
            insns.push(0x000c); // move-result-object v0
            if spec.return_descriptor != "Ljava/lang/Object;" {
                let type_idx = spec.return_type_idx.expect("validated above");
                insns.push(0x001f); // check-cast v0, type@BBBB (21c)
                insns.push(checked_index(type_idx)?);
            }
            insns.push(0x0011); // return-object v0
        }
        Kind::Long => {
            insns.push(0x000b); // move-result-wide v0
            insns.push(0x0010); // return-wide v0
        }
        Kind::Double => {
            insns.push(0x000b); // move-result-wide v0
            push_invoke_static(insns, symbols.long_bits_to_double, &[0, 1])?;
            insns.push(0x000b); // move-result-wide v0
            insns.push(0x0010); // return-wide v0
        }
        Kind::Float => {
            insns.push(0x000b); // move-result-wide v0
            push_unary_same(insns, 0x84, 0); // long-to-int v0, v0
            push_invoke_static(insns, symbols.int_bits_to_float, &[0])?;
            insns.push(0x000a); // move-result v0
            insns.push(0x000f); // return v0
        }
        Kind::Boolean => {
            insns.push(0x000b); // move-result-wide v0
            push_unary_same(insns, 0x84, 0); // long-to-int v0, v0
                                             // and-int/lit8 v0, v0, 1 (22b)
            insns.push(0x00dd);
            insns.push(0x0100);
            insns.push(0x000f); // return v0
        }
        Kind::Byte | Kind::Char | Kind::Short => {
            insns.push(0x000b); // move-result-wide v0
            push_unary_same(insns, 0x84, 0); // long-to-int v0, v0
            let opcode = match return_kind {
                Kind::Byte => 0x8d, // int-to-byte
                Kind::Char => 0x8e, // int-to-char
                _ => 0x8f,          // int-to-short
            };
            push_unary_same(insns, opcode, 0);
            insns.push(0x000f); // return v0
        }
        Kind::Int => {
            insns.push(0x000b); // move-result-wide v0
            push_unary_same(insns, 0x84, 0); // long-to-int v0, v0
            insns.push(0x000f); // return v0
        }
    }
    Ok(())
}

/// Generate the replacement `code_item` for one extracted method.
///
/// Work registers sit below the original parameter area
/// (`registers_size = W + ins_size` for the tier's `W`), so every
/// `35c` operand stays in the 4-bit register range even when the
/// original parameter area is wider than 16 registers. No tries
/// and no debug info.
pub fn generate_stub(spec: &StubSpec, symbols: &BridgeSymbols) -> Result<CodeItem, StubError> {
    let return_kind = Kind::parse(&spec.return_descriptor, true)?;
    let parameter_kinds = spec
        .parameters
        .iter()
        .map(|descriptor| Kind::parse(descriptor, false))
        .collect::<Result<Vec<_>, _>>()?;
    if parameter_kinds.len() > i16::MAX as usize {
        return Err(StubError::TooManyArguments {
            count: parameter_kinds.len(),
        });
    }
    let scalar_count = parameter_kinds.iter().filter(|k| k.is_scalar()).count();
    let ref_count = parameter_kinds.len() - scalar_count;
    let tier = tier_of(scalar_count, ref_count);
    let work_regs: u16 = [2, 12, 7][tier];
    let outs_size: u16 = [2, 12, 4][tier];
    let ins_size = u32::from(!spec.is_static)
        + parameter_kinds
            .iter()
            .map(|kind| u32::from(kind.slots()))
            .sum::<u32>();
    if ins_size > u32::from(u16::MAX - work_regs) {
        return Err(StubError::TooManyRegisters { ins_size });
    }
    let ins_size = ins_size as u16;

    // Validate every referenced index before emitting anything.
    checked_index(symbols.exec_method(tier, return_kind.channel()))?;
    if tier > 0 && parameter_kinds.contains(&Kind::Float) {
        checked_index(symbols.float_to_raw_int_bits)?;
    }
    if tier > 0 && parameter_kinds.contains(&Kind::Double) {
        checked_index(symbols.double_to_raw_long_bits)?;
    }
    if return_kind == Kind::Float {
        checked_index(symbols.int_bits_to_float)?;
    }
    if return_kind == Kind::Double {
        checked_index(symbols.long_bits_to_double)?;
    }
    if tier == 2 && scalar_count > 0 {
        checked_index(symbols.long_array_type)?;
    }
    if tier == 2 && ref_count > 0 {
        checked_index(symbols.object_array_type)?;
    }
    if return_kind == Kind::Object && spec.return_descriptor != "Ljava/lang/Object;" {
        checked_index(
            spec.return_type_idx
                .ok_or(StubError::MissingReturnTypeIndex)?,
        )?;
    }

    let mut insns = Vec::new();
    push_const_i32(&mut insns, 0, spec.method_id as i32);
    if spec.is_static {
        push_const_null(&mut insns, 1);
    } else {
        // move-object/from16 v1, p0 (p0 sits at v{work_regs})
        push_move_from16(&mut insns, 0x08, 1, work_regs);
    }

    match tier {
        0 => {
            push_invoke_static(
                &mut insns,
                symbols.exec_method(0, return_kind.channel()),
                &[0, 1],
            )?;
        }
        1 => {
            // Scalar slots s0..s3 at v2..v3, v4..v5, v6..v7,
            // v8..v9; reference slots r0..r1 at v10, v11.
            let mut param_reg = work_regs + u16::from(!spec.is_static);
            let mut scalar_idx = 0u8;
            let mut ref_idx = 0u8;
            for kind in &parameter_kinds {
                if kind.is_scalar() {
                    push_pack_scalar(&mut insns, *kind, 2 + 2 * scalar_idx, param_reg, symbols)?;
                    scalar_idx += 1;
                } else {
                    push_move_from16(&mut insns, 0x08, 10 + ref_idx, param_reg);
                    ref_idx += 1;
                }
                param_reg += kind.slots();
            }
            // Initialize unused slots so the ART verifier sees
            // every invoke-range register defined.
            for slot in scalar_idx..4 {
                push_const_wide_zero(&mut insns, 2 + 2 * slot);
            }
            for slot in ref_idx..2 {
                push_const_null(&mut insns, 10 + slot);
            }
            push_invoke_static_range(
                &mut insns,
                symbols.exec_method(1, return_kind.channel()),
                0,
                12,
            )?;
        }
        _ => {
            // v2 = long[] scalars or null, v3 = Object[] refs or
            // null, v4..v5 staging, v6 array length / index.
            if scalar_count > 0 {
                push_const16(&mut insns, 6, scalar_count as u32);
                insns.push(0x6223); // new-array v2, v6, [J (22c)
                insns.push(checked_index(symbols.long_array_type)?);
            } else {
                push_const_null(&mut insns, 2);
            }
            if ref_count > 0 {
                push_const16(&mut insns, 6, ref_count as u32);
                insns.push(0x6323); // new-array v3, v6, [Ljava/lang/Object;
                insns.push(checked_index(symbols.object_array_type)?);
            } else {
                push_const_null(&mut insns, 3);
            }
            let mut param_reg = work_regs + u16::from(!spec.is_static);
            let mut scalar_idx = 0u32;
            let mut ref_idx = 0u32;
            for kind in &parameter_kinds {
                if kind.is_scalar() {
                    push_pack_scalar(&mut insns, *kind, 4, param_reg, symbols)?;
                    push_const_small(&mut insns, 6, scalar_idx);
                    insns.push(0x044c); // aput-wide v4, v2, v6 (23x)
                    insns.push(0x0602);
                    scalar_idx += 1;
                } else {
                    push_move_from16(&mut insns, 0x08, 4, param_reg);
                    push_const_small(&mut insns, 6, ref_idx);
                    insns.push(0x044d); // aput-object v4, v3, v6 (23x)
                    insns.push(0x0603);
                    ref_idx += 1;
                }
                param_reg += kind.slots();
            }
            push_invoke_static(
                &mut insns,
                symbols.exec_method(2, return_kind.channel()),
                &[0, 1, 2, 3],
            )?;
        }
    }

    push_return_decode(&mut insns, spec, return_kind, symbols)?;

    Ok(CodeItem {
        registers_size: work_regs + ins_size,
        ins_size,
        outs_size,
        debug_info_off: 0,
        debug_info: None,
        insns,
        tries: Vec::new(),
        handlers: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode;

    fn symbols() -> BridgeSymbols {
        BridgeSymbols {
            long_array_type: 40,
            object_array_type: 41,
            exec0_methods: [100, 101, 102],
            exec_fast_methods: [110, 111, 112],
            exec_arr_methods: [120, 121, 122],
            float_to_raw_int_bits: 200,
            int_bits_to_float: 201,
            double_to_raw_long_bits: 202,
            long_bits_to_double: 203,
        }
    }

    fn spec(parameters: &[&str], return_descriptor: &str) -> StubSpec {
        StubSpec {
            method_id: 7,
            is_static: false,
            parameters: parameters.iter().map(|s| s.to_string()).collect(),
            return_descriptor: return_descriptor.to_string(),
            return_type_idx: Some(42),
        }
    }

    fn method_indices(code: &CodeItem) -> Vec<u32> {
        let scanned = opcode::scan(&code.insns).unwrap();
        assert!(scanned.iter().all(|insn| insn.payload.is_none()));
        scanned
            .iter()
            .flat_map(|insn| opcode::index_operands(&code.insns, insn.pc).unwrap())
            .filter(|(kind, _)| *kind == opcode::IndexKind::Method)
            .map(|(_, idx)| idx)
            .collect()
    }

    #[test]
    fn tier0_static_void_uses_2_work_regs_and_exec0v() {
        let mut s = spec(&[], "V");
        s.is_static = true;
        let code = generate_stub(&s, &symbols()).unwrap();
        assert_eq!(code.registers_size, 2);
        assert_eq!(code.ins_size, 0);
        assert_eq!(code.outs_size, 2);
        // const v0, id; const/4 v1, 0; invoke-static {v0, v1}
        // exec0V; return-void
        assert_eq!(
            code.insns,
            vec![0x0014, 7, 0, 0x0112, 0x2071, 100, 0x0010, 0x000e]
        );
    }

    #[test]
    fn tier0_instance_object_return_check_casts() {
        let code = generate_stub(&spec(&[], "Ljava/lang/String;"), &symbols()).unwrap();
        assert_eq!(code.registers_size, 3); // 2 work + this
        assert_eq!(code.ins_size, 1);
        assert_eq!(method_indices(&code), vec![102]); // exec0L
                                                      // move-object/from16 v1, v2
        assert!(code.insns.windows(2).any(|w| w == [0x0108, 2]));
        assert_eq!(&code.insns[code.insns.len() - 3..], &[0x001f, 42, 0x0011]);
        // Object return needs no check-cast.
        let code = generate_stub(&spec(&[], "Ljava/lang/Object;"), &symbols()).unwrap();
        assert!(!code.insns.contains(&0x001f));
    }

    #[test]
    fn tier1_fast_boundary_4_scalars_2_refs_uses_12_regs_and_no_array() {
        // (int, double, String, long, boolean, Object) is 4
        // scalars + 2 refs; use (I, J, F, Z, String, Object) to
        // stay at the boundary with a float pack as well.
        let code = generate_stub(
            &spec(
                &[
                    "I",
                    "J",
                    "F",
                    "Z",
                    "Ljava/lang/String;",
                    "Ljava/lang/Object;",
                ],
                "J",
            ),
            &symbols(),
        )
        .unwrap();
        assert_eq!(code.ins_size, 1 + 1 + 2 + 1 + 1 + 1 + 1);
        assert_eq!(code.registers_size, 12 + code.ins_size);
        assert_eq!(code.outs_size, 12);
        // No new-array anywhere; one invoke-static/range of 12
        // registers starting at v0 to execFastJ, after the float
        // bit conversion.
        assert!(!code.insns.iter().any(|unit| unit & 0xff == 0x23));
        assert!(code.insns.windows(3).any(|w| w == [0x0c77, 111, 0]));
        assert_eq!(method_indices(&code), vec![200, 111]);
        // All four scalar slots and both reference slots are
        // used, so no const-wide/16 or const/4 slot init appears
        // (the only const/4 would be a null slot).
        assert!(!code.insns.iter().any(|unit| unit & 0xff == 0x16));
    }

    #[test]
    fn tier1_unused_slots_are_initialized() {
        let code = generate_stub(&spec(&["I"], "V"), &symbols()).unwrap();
        assert_eq!(code.registers_size, 12 + 2);
        assert_eq!(code.outs_size, 12);
        // s1..s3 at v4, v6, v8 get const-wide/16 0; r0, r1 at
        // v10, v11 get const/4 0.
        for reg in [4u16, 6, 8] {
            assert!(
                code.insns.windows(2).any(|w| w == [0x0016 | (reg << 8), 0]),
                "scalar slot v{reg}"
            );
        }
        for reg in [10u16, 11] {
            assert!(
                code.insns.contains(&(0x0012 | (reg << 8))),
                "ref slot v{reg}"
            );
        }
        assert_eq!(method_indices(&code), vec![110]); // execFastV
    }

    #[test]
    fn tier1_float_and_double_pack_and_narrow_returns() {
        // Float parameter packs through floatToRawIntBits +
        // int-to-long; boolean return narrows with and-int/lit8.
        let code = generate_stub(&spec(&["F"], "Z"), &symbols()).unwrap();
        assert_eq!(method_indices(&code), vec![200, 111]);
        assert_eq!(
            &code.insns[code.insns.len() - 5..],
            &[0x000b, 0x0084, 0x00dd, 0x0100, 0x000f]
        );
        // Double parameter and return use both Double conversions.
        let code = generate_stub(&spec(&["D"], "D"), &symbols()).unwrap();
        assert_eq!(method_indices(&code), vec![202, 111, 203]);
        // Float return uses intBitsToFloat after long-to-int.
        let code = generate_stub(&spec(&["I"], "F"), &symbols()).unwrap();
        assert_eq!(method_indices(&code), vec![111, 201]);
        // Narrow integer returns use int-to-byte/char/short.
        for (descriptor, opcode) in [("B", 0x008du16), ("C", 0x008e), ("S", 0x008f)] {
            let code = generate_stub(&spec(&["I"], descriptor), &symbols()).unwrap();
            assert_eq!(
                &code.insns[code.insns.len() - 4..],
                &[0x000b, 0x0084, opcode, 0x000f],
                "{descriptor}"
            );
        }
        // Int and long returns decode without extra conversion.
        let code = generate_stub(&spec(&["I"], "I"), &symbols()).unwrap();
        assert_eq!(
            &code.insns[code.insns.len() - 3..],
            &[0x000b, 0x0084, 0x000f]
        );
        let code = generate_stub(&spec(&["J"], "J"), &symbols()).unwrap();
        assert_eq!(&code.insns[code.insns.len() - 2..], &[0x000b, 0x0010]);
    }

    #[test]
    fn tier2_5_scalars_allocates_long_array_only_and_uses_7_work_regs() {
        let code = generate_stub(&spec(&["I", "I", "I", "I", "I"], "I"), &symbols()).unwrap();
        assert_eq!(code.ins_size, 6);
        assert_eq!(code.registers_size, 7 + 6);
        assert_eq!(code.outs_size, 4);
        // new-array v2, v6, [J with const/16 v6, 5; refs = null.
        assert!(code.insns.windows(2).any(|w| w == [0x0613, 5]));
        assert!(code.insns.windows(2).any(|w| w == [0x6223, 40]));
        assert!(code.insns.contains(&0x0312)); // const/4 v3, 0
        assert!(!code.insns.windows(2).any(|w| w == [0x6323, 41]));
        // Five aput-wide stores, then invoke-static {v0, v1, v2, v3} execArrJ.
        assert_eq!(code.insns.iter().filter(|unit| **unit == 0x044c).count(), 5);
        assert!(code.insns.windows(3).any(|w| w == [0x4071, 121, 0x3210]));
        assert_eq!(method_indices(&code), vec![121]);
    }

    #[test]
    fn tier2_3_refs_allocates_object_array_only() {
        let code = generate_stub(
            &spec(
                &["Ljava/lang/String;", "Ljava/lang/Object;", "[I"],
                "Ljava/lang/String;",
            ),
            &symbols(),
        )
        .unwrap();
        assert_eq!(code.registers_size, 7 + 4);
        assert_eq!(code.outs_size, 4);
        // scalars = null; new-array v3, v6, [Ljava/lang/Object;
        assert!(code.insns.contains(&0x0212)); // const/4 v2, 0
        assert!(code.insns.windows(2).any(|w| w == [0x6323, 41]));
        assert!(!code.insns.windows(2).any(|w| w == [0x6223, 40]));
        assert_eq!(code.insns.iter().filter(|unit| **unit == 0x044d).count(), 3);
        assert!(code.insns.windows(3).any(|w| w == [0x4071, 122, 0x3210]));
        assert_eq!(method_indices(&code), vec![122]); // execArrL
        assert_eq!(&code.insns[code.insns.len() - 3..], &[0x001f, 42, 0x0011]);
    }

    #[test]
    fn tier2_mixed_wide_and_float_pack_through_staging_pair() {
        // 5 scalars including double and float, 1 ref.
        let code = generate_stub(
            &spec(&["D", "F", "J", "I", "Z", "Ljava/lang/String;"], "V"),
            &symbols(),
        )
        .unwrap();
        assert_eq!(method_indices(&code), vec![202, 200, 120]);
        assert!(code.insns.windows(2).any(|w| w == [0x6223, 40]));
        assert!(code.insns.windows(2).any(|w| w == [0x6323, 41]));
    }

    #[test]
    fn bridge_needs_full_contract_is_13_methods_5_types() {
        let needs = BridgeNeeds::full();
        assert_eq!(needs.methods("Lcom/shield/rt/VmpRuntime;").len(), 13);
        assert_eq!(needs.types("Lcom/shield/rt/VmpRuntime;").len(), 5);
    }

    #[test]
    fn bridge_needs_selects_only_referenced_tiers_and_conversions() {
        // One tier-1 int method: only execFastJ, no conversions,
        // no array types.
        let needs = BridgeNeeds::for_signatures(&["I"], &[&["I"]]);
        let methods = needs.methods("Lcom/shield/rt/VmpRuntime;");
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].name, "execFastJ");
        assert_eq!(needs.types("Lcom/shield/rt/VmpRuntime;").len(), 1);
        // Tier-0 float return still needs intBitsToFloat.
        let needs = BridgeNeeds::for_signatures(&["F"], &[&[]]);
        let names: Vec<&str> = needs
            .methods("Lcom/shield/rt/VmpRuntime;")
            .iter()
            .map(|m| m.name)
            .collect();
        assert_eq!(names, vec!["exec0J", "intBitsToFloat"]);
        // Tier-2 refs-only: execArrL + object array, no long array.
        let needs = BridgeNeeds::for_signatures(
            &["Ljava/lang/String;"],
            &[&[
                "Ljava/lang/Object;",
                "Ljava/lang/Object;",
                "Ljava/lang/Object;",
            ]],
        );
        assert!(needs.object_array && !needs.long_array);
        assert_eq!(needs.methods("Lcom/shield/rt/VmpRuntime;").len(), 1);
    }

    #[test]
    fn invoke_static_35c_encodes_four_and_five_registers() {
        let mut four = Vec::new();
        push_invoke_static(&mut four, 121, &[0, 1, 2, 3]).unwrap();
        assert_eq!(four, vec![0x4071, 121, 0x3210]);
        let mut five = Vec::new();
        push_invoke_static(&mut five, 122, &[1, 2, 3, 4, 5]).unwrap();
        assert_eq!(five, vec![0x5571, 122, 0x4321]);
    }

    #[test]
    fn rejects_bad_descriptors_and_missing_return_type() {
        assert!(matches!(
            generate_stub(&spec(&["V"], "V"), &symbols()),
            Err(StubError::BadDescriptor { .. })
        ));
        assert!(matches!(
            generate_stub(&spec(&[], "Lcom/example/A"), &symbols()),
            Err(StubError::BadDescriptor { .. })
        ));
        let mut s = spec(&[], "[I");
        s.return_type_idx = None;
        assert_eq!(
            generate_stub(&s, &symbols()),
            Err(StubError::MissingReturnTypeIndex)
        );
        let mut bad_symbols = symbols();
        bad_symbols.exec0_methods[0] = 70_000;
        let mut s = spec(&[], "V");
        s.is_static = true;
        assert_eq!(
            generate_stub(&s, &bad_symbols),
            Err(StubError::IndexTooLarge { index: 70_000 })
        );
    }
}
