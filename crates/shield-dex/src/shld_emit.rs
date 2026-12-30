//! SHLD VMP emission (`docs/shield-dex.md` §7): lowered IR to the
//! three plaintext sections `SEC_VMP_ISA`, `SEC_VMP_POOLS`,
//! `SEC_VMP_METHODS`, and into the AEAD container.
//!
//! Operand encoding (little-endian, registers are `u8` since
//! `registers_size <= 240`): the M1.1 slice encodings are kept
//! verbatim (`MOVE_32 dst src`, `CONST_32 dst i32`, `GOTO i32`
//! relative to the instruction's first byte, `IF_I32 lhs rhs cond
//! i32`, `IF_I32Z src cond i32`, `ADD_I32 dst lhs rhs`). The
//! remaining ops follow the same shape: register operands first,
//! then `u8` sub-codes / `value_kind`, then `u32` pool indices or
//! immediates; `SWITCH` is `src u32_count (key i32, rel i32)*
//! default_rel i32`; invoke-like ops are `pool_idx u32 argc u8
//! argv[argc] u8`; `BIN_I32_IMM` is `dst reg imm i32 bin_op u8
//! imm_side u8` (0 = immediate is rhs, 1 = immediate is lhs, for
//! `rsub`); `FILL_ARRAY` is `array width u16 byte_len u32 data`.

use std::collections::BTreeMap;
use std::fmt;

use shield_core::shld::container::{encode_container, ContainerError, SectionInput, ShldHeader};
use shield_core::shld::isa;
use shield_core::shld::perm::OpcodePermutation;
use shield_core::shld::vmp::{encode_vmp_methods, TryEntry, VmpBuildError, VmpMethodInput};

use crate::dispatch::{ClosedWorldIndex, DispatchSliceSpec};
use crate::extractor::{ExtractedMethod, InvokeKind, IrOp, Operand, Symbols, ValueKind};
use crate::mutf8::encode_mutf8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmitError {
    /// Symbol lookup failed for a referenced index.
    MissingSymbol {
        what: &'static str,
        index: u32,
    },
    /// Branch/try target is not an instruction boundary.
    BadTarget {
        orig_pc: usize,
    },
    RegisterOutOfRange(u16),
    TooManyArgs(usize),
    SizeOverflow,
    Build(VmpBuildError),
    Container(ContainerError),
}

impl fmt::Display for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EmitError::MissingSymbol { what, index } => {
                write!(f, "missing {what} symbol for index {index}")
            }
            EmitError::BadTarget { orig_pc } => {
                write!(f, "target orig_pc {orig_pc} is not an instruction boundary")
            }
            EmitError::RegisterOutOfRange(r) => write!(f, "register {r} exceeds u8"),
            EmitError::TooManyArgs(n) => write!(f, "argument count {n} exceeds u8"),
            EmitError::SizeOverflow => write!(f, "emitted section exceeds u32 limits"),
            EmitError::Build(e) => write!(f, "{e}"),
            EmitError::Container(e) => write!(f, "{e:?}"),
        }
    }
}

impl std::error::Error for EmitError {}

impl From<VmpBuildError> for EmitError {
    fn from(e: VmpBuildError) -> Self {
        EmitError::Build(e)
    }
}
impl From<ContainerError> for EmitError {
    fn from(e: ContainerError) -> Self {
        EmitError::Container(e)
    }
}

fn u32_of(n: usize) -> Result<u32, EmitError> {
    u32::try_from(n).map_err(|_| EmitError::SizeOverflow)
}

/// The plaintext VMP sections (§7.1–§7.3 plus the optional
/// `SEC_VMP_DISPATCH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedSections {
    pub isa: Vec<u8>,
    pub pools: Vec<u8>,
    pub methods: Vec<u8>,
    /// `SEC_VMP_DISPATCH` plaintext, present only when at least
    /// one pool method reference resolves to a protected target.
    pub dispatch: Option<Vec<u8>>,
}

/// (owner, name, desc, params, flags, ret, dispatch_idx_plus_1)
type PoolMethodEntry = (u32, u32, u32, Vec<u8>, u16, u8, u32);

#[derive(Default)]
struct Pools {
    strings: Vec<Vec<u8>>,
    string_map: BTreeMap<Vec<u8>, u32>,
    types: Vec<(u32, u32)>, // desc_str_idx, findclass_str_idx
    type_map: BTreeMap<String, u32>,
    fields: Vec<(u32, u32, u32, u16, u8)>, // owner, name, desc, flags, kind
    field_map: BTreeMap<u32, u32>,         // dex field_idx -> pool idx
    methods: Vec<PoolMethodEntry>,
    /// (owner descriptor, name, proto) per pool method, for
    /// closed-world dispatch resolution after collection.
    method_keys: Vec<(String, String, String)>,
    method_map: BTreeMap<u32, u32>,
    dex_string_map: BTreeMap<u32, u32>,
    dex_type_map: BTreeMap<u32, u32>,
}

impl Pools {
    fn string(&mut self, value: &str) -> u32 {
        self.string_bytes(encode_mutf8(value))
    }
    fn string_bytes(&mut self, bytes: Vec<u8>) -> u32 {
        if let Some(&idx) = self.string_map.get(&bytes) {
            return idx;
        }
        let idx = self.strings.len() as u32;
        self.string_map.insert(bytes.clone(), idx);
        self.strings.push(bytes);
        idx
    }
    fn type_desc(&mut self, desc: &str) -> u32 {
        if let Some(&idx) = self.type_map.get(desc) {
            return idx;
        }
        let desc_idx = self.string(desc);
        let findclass = if desc.len() > 2 && desc.starts_with('L') && desc.ends_with(';') {
            &desc[1..desc.len() - 1]
        } else {
            desc
        };
        let findclass_idx = self.string(findclass);
        let idx = self.types.len() as u32;
        self.type_map.insert(desc.to_string(), idx);
        self.types.push((desc_idx, findclass_idx));
        idx
    }
    fn dex_type(&mut self, symbols: &dyn Symbols, type_idx: u32) -> Result<u32, EmitError> {
        if let Some(&idx) = self.dex_type_map.get(&type_idx) {
            return Ok(idx);
        }
        let desc = symbols
            .type_descriptor(type_idx)
            .ok_or(EmitError::MissingSymbol {
                what: "type",
                index: type_idx,
            })?;
        let idx = self.type_desc(&desc);
        self.dex_type_map.insert(type_idx, idx);
        Ok(idx)
    }
    fn dex_string(&mut self, symbols: &dyn Symbols, string_idx: u32) -> Result<u32, EmitError> {
        if let Some(&idx) = self.dex_string_map.get(&string_idx) {
            return Ok(idx);
        }
        // Raw MUTF-8, not the decoded value: unpaired surrogates
        // must reach the pool byte-for-byte (see Symbols).
        let bytes = symbols
            .string_mutf8(string_idx)
            .ok_or(EmitError::MissingSymbol {
                what: "string",
                index: string_idx,
            })?;
        let idx = self.string_bytes(bytes);
        self.dex_string_map.insert(string_idx, idx);
        Ok(idx)
    }
    fn field(
        &mut self,
        symbols: &dyn Symbols,
        field_idx: u32,
        is_static: bool,
    ) -> Result<u32, EmitError> {
        if let Some(&idx) = self.field_map.get(&field_idx) {
            return Ok(idx);
        }
        let sig = symbols.field(field_idx).ok_or(EmitError::MissingSymbol {
            what: "field",
            index: field_idx,
        })?;
        let owner = self.type_desc(&sig.class_descriptor);
        let name = self.string(&sig.name);
        let desc = self.string(&sig.descriptor);
        let kind = ValueKind::of_descriptor(&sig.descriptor).code();
        let idx = self.fields.len() as u32;
        self.field_map.insert(field_idx, idx);
        self.fields
            .push((owner, name, desc, u16::from(is_static), kind));
        Ok(idx)
    }
    fn method(
        &mut self,
        symbols: &dyn Symbols,
        method_idx: u32,
        kind: InvokeKind,
    ) -> Result<u32, EmitError> {
        if let Some(&idx) = self.method_map.get(&method_idx) {
            return Ok(idx);
        }
        let sig = symbols.method(method_idx).ok_or(EmitError::MissingSymbol {
            what: "method",
            index: method_idx,
        })?;
        let owner = self.type_desc(&sig.class_descriptor);
        let name = self.string(&sig.name);
        let desc = self.string(&format!(
            "({}){}",
            sig.params.concat(),
            sig.return_descriptor
        ));
        let params: Vec<u8> = sig
            .params
            .iter()
            .map(|p| ValueKind::of_descriptor(p).code())
            .collect();
        let mut flags = 0u16;
        if kind == InvokeKind::Static {
            flags |= 1;
        }
        if sig.name == "<init>" {
            flags |= 2;
        }
        if kind == InvokeKind::Interface {
            flags |= 4;
        }
        let ret = ValueKind::of_descriptor(&sig.return_descriptor).code();
        let idx = self.methods.len() as u32;
        self.method_map.insert(method_idx, idx);
        self.method_keys.push((
            sig.class_descriptor.clone(),
            sig.name.clone(),
            format!("({}){}", sig.params.concat(), sig.return_descriptor),
        ));
        self.methods
            .push((owner, name, desc, params, flags, ret, 0));
        Ok(idx)
    }

    fn encode(&self) -> Result<Vec<u8>, EmitError> {
        let header = 48usize;
        let string_tbl_off = header;
        let type_tbl_off = string_tbl_off + self.strings.len() * 8;
        let field_tbl_off = type_tbl_off + self.types.len() * 8;
        let method_tbl_off = field_tbl_off + self.fields.len() * 16;
        let param_kinds_off = method_tbl_off + self.methods.len() * 24;
        let mut param_blob: Vec<u8> = Vec::new();
        let mut param_offs = Vec::new();
        for (_, _, _, params, _, _, _) in &self.methods {
            param_offs.push(u32_of(param_blob.len())?);
            param_blob.extend_from_slice(params);
        }
        let param_kinds_len = param_blob.len();
        while !param_blob.len().is_multiple_of(4) {
            param_blob.push(0);
        }
        let str_blob_off = param_kinds_off + param_blob.len();
        let mut str_blob: Vec<u8> = Vec::new();
        let mut string_entries = Vec::new();
        for bytes in &self.strings {
            string_entries.push((u32_of(str_blob.len())?, u32_of(bytes.len())?));
            str_blob.extend_from_slice(bytes);
            str_blob.push(0);
        }
        let mut out = Vec::new();
        for v in [
            self.strings.len(),
            self.types.len(),
            self.fields.len(),
            self.methods.len(),
            string_tbl_off,
            type_tbl_off,
            field_tbl_off,
            method_tbl_off,
            param_kinds_off,
            param_kinds_len,
            str_blob_off,
            str_blob.len(),
        ] {
            out.extend_from_slice(&u32_of(v)?.to_le_bytes());
        }
        for (off, len) in string_entries {
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
        }
        for (desc, findclass) in &self.types {
            out.extend_from_slice(&desc.to_le_bytes());
            out.extend_from_slice(&findclass.to_le_bytes());
        }
        for (owner, name, desc, flags, kind) in &self.fields {
            out.extend_from_slice(&owner.to_le_bytes());
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&desc.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.push(*kind);
            out.push(0);
        }
        for (i, (owner, name, desc, params, flags, ret, dispatch_idx_plus_1)) in
            self.methods.iter().enumerate()
        {
            out.extend_from_slice(&owner.to_le_bytes());
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&desc.to_le_bytes());
            out.extend_from_slice(&param_offs[i].to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.push(*ret);
            out.push(u8::try_from(params.len()).map_err(|_| EmitError::SizeOverflow)?);
            out.extend_from_slice(&dispatch_idx_plus_1.to_le_bytes());
        }
        out.extend_from_slice(&param_blob);
        out.extend_from_slice(&str_blob);
        Ok(out)
    }
}

fn reg(r: u16) -> Result<u8, EmitError> {
    u8::try_from(r).map_err(|_| EmitError::RegisterOutOfRange(r))
}

fn args_bytes(out: &mut Vec<u8>, args: &[u16]) -> Result<(), EmitError> {
    out.push(u8::try_from(args.len()).map_err(|_| EmitError::TooManyArgs(args.len()))?);
    for &a in args {
        out.push(reg(a)?);
    }
    Ok(())
}

/// Encode one instruction; `rel` resolves an original pc to a
/// signed offset relative to this instruction's first byte.
fn encode_op(
    op: &IrOp,
    perm: &OpcodePermutation,
    pools: &Pools,
    rel: &dyn Fn(usize) -> Result<i32, EmitError>,
) -> Result<Vec<u8>, EmitError> {
    let mut out = vec![perm.encode(op.canonical_opcode().unwrap_or(0))];
    let pool = |map: &BTreeMap<u32, u32>, idx: u32, what: &'static str| {
        map.get(&idx)
            .copied()
            .ok_or(EmitError::MissingSymbol { what, index: idx })
    };
    match op {
        IrOp::Nop | IrOp::ReturnVoid => {}
        IrOp::Move { dst, src, .. } => out.extend([reg(*dst)?, reg(*src)?]),
        IrOp::Const32 { dst, value } => {
            out.push(reg(*dst)?);
            out.extend_from_slice(&value.to_le_bytes());
        }
        IrOp::Const64 { dst, value } => {
            out.push(reg(*dst)?);
            out.extend_from_slice(&value.to_le_bytes());
        }
        IrOp::ConstNull { dst } => out.push(reg(*dst)?),
        IrOp::ConstString { dst, string_idx } => {
            out.push(reg(*dst)?);
            out.extend_from_slice(
                &pool(&pools.dex_string_map, *string_idx, "string")?.to_le_bytes(),
            );
        }
        IrOp::ConstClass { dst, type_idx } => {
            out.push(reg(*dst)?);
            out.extend_from_slice(&pool(&pools.dex_type_map, *type_idx, "type")?.to_le_bytes());
        }
        IrOp::Return { src, .. } => out.push(reg(*src)?),
        IrOp::Goto { target_pc } => out.extend_from_slice(&rel(*target_pc)?.to_le_bytes()),
        IrOp::If {
            zero,
            cond,
            lhs,
            rhs,
            target_pc,
            ..
        } => {
            out.push(reg(*lhs)?);
            if !zero {
                out.push(reg(rhs.unwrap_or(0))?);
            }
            out.push(*cond);
            out.extend_from_slice(&rel(*target_pc)?.to_le_bytes());
        }
        IrOp::Switch {
            src,
            cases,
            default_pc,
        } => {
            out.push(reg(*src)?);
            out.extend_from_slice(&u32_of(cases.len())?.to_le_bytes());
            for (key, target) in cases {
                out.extend_from_slice(&key.to_le_bytes());
                out.extend_from_slice(&rel(*target)?.to_le_bytes());
            }
            out.extend_from_slice(&rel(*default_pc)?.to_le_bytes());
        }
        IrOp::Throw { src } => out.push(reg(*src)?),
        IrOp::MoveException { dst } => out.push(reg(*dst)?),
        IrOp::Cmp {
            kind,
            dst,
            lhs,
            rhs,
        } => out.extend([reg(*dst)?, reg(*lhs)?, reg(*rhs)?, kind.sub_code()]),
        IrOp::BinOp {
            op: binop,
            dst,
            lhs,
            rhs,
            ..
        } => match (lhs, rhs) {
            (Operand::Reg(l), Operand::Reg(r)) => {
                out.extend([reg(*dst)?, reg(*l)?, reg(*r)?]);
            }
            (Operand::Reg(l), Operand::Imm(imm)) => {
                out.extend([reg(*dst)?, reg(*l)?]);
                out.extend_from_slice(&imm.to_le_bytes());
                out.extend([binop.sub_code(), 0]);
            }
            (Operand::Imm(imm), Operand::Reg(r)) => {
                out.extend([reg(*dst)?, reg(*r)?]);
                out.extend_from_slice(&imm.to_le_bytes());
                out.extend([binop.sub_code(), 1]);
            }
            (Operand::Imm(_), Operand::Imm(_)) => {
                return Err(EmitError::BadTarget { orig_pc: 0 });
            }
        },
        IrOp::Unary {
            op: unary,
            dst,
            src,
        } => {
            out.extend([reg(*dst)?, reg(*src)?, unary.sub_code().0]);
        }
        IrOp::NewInstance { dst, type_idx } => {
            out.push(reg(*dst)?);
            out.extend_from_slice(&pool(&pools.dex_type_map, *type_idx, "type")?.to_le_bytes());
        }
        IrOp::NewObject {
            dst,
            type_idx,
            method_idx,
            args,
        } => {
            out.push(reg(*dst)?);
            out.extend_from_slice(&pool(&pools.dex_type_map, *type_idx, "type")?.to_le_bytes());
            out.extend_from_slice(&pool(&pools.method_map, *method_idx, "method")?.to_le_bytes());
            args_bytes(&mut out, args)?;
        }
        IrOp::CheckCast { reg: r, type_idx } => {
            out.push(reg(*r)?);
            out.extend_from_slice(&pool(&pools.dex_type_map, *type_idx, "type")?.to_le_bytes());
        }
        IrOp::InstanceOf { dst, src, type_idx } => {
            out.extend([reg(*dst)?, reg(*src)?]);
            out.extend_from_slice(&pool(&pools.dex_type_map, *type_idx, "type")?.to_le_bytes());
        }
        IrOp::NewArray {
            dst,
            size,
            type_idx,
        } => {
            out.extend([reg(*dst)?, reg(*size)?]);
            out.extend_from_slice(&pool(&pools.dex_type_map, *type_idx, "type")?.to_le_bytes());
        }
        IrOp::ArrayLength { dst, src } => out.extend([reg(*dst)?, reg(*src)?]),
        IrOp::ArrayGet {
            kind,
            dst,
            array,
            index,
        } => out.extend([kind.code(), reg(*dst)?, reg(*array)?, reg(*index)?]),
        IrOp::ArrayPut {
            kind,
            value,
            array,
            index,
        } => out.extend([kind.code(), reg(*value)?, reg(*array)?, reg(*index)?]),
        IrOp::FillArray { array, width, data } => {
            out.push(reg(*array)?);
            out.extend_from_slice(&width.to_le_bytes());
            out.extend_from_slice(&u32_of(data.len())?.to_le_bytes());
            out.extend_from_slice(data);
        }
        IrOp::FilledNewArray { type_idx, args } => {
            out.extend_from_slice(&pool(&pools.dex_type_map, *type_idx, "type")?.to_le_bytes());
            args_bytes(&mut out, args)?;
        }
        IrOp::FieldGet {
            kind,
            field_idx,
            obj,
            dst,
        } => {
            out.push(reg(*dst)?);
            if let Some(o) = obj {
                out.push(reg(*o)?);
            }
            out.extend_from_slice(&pool(&pools.field_map, *field_idx, "field")?.to_le_bytes());
            out.push(kind.code());
        }
        IrOp::FieldPut {
            kind,
            field_idx,
            obj,
            value,
        } => {
            out.push(reg(*value)?);
            if let Some(o) = obj {
                out.push(reg(*o)?);
            }
            out.extend_from_slice(&pool(&pools.field_map, *field_idx, "field")?.to_le_bytes());
            out.push(kind.code());
        }
        IrOp::Invoke {
            method_idx, args, ..
        } => {
            out.extend_from_slice(&pool(&pools.method_map, *method_idx, "method")?.to_le_bytes());
            args_bytes(&mut out, args)?;
        }
        IrOp::MoveResult { dst, .. } => out.push(reg(*dst)?),
        IrOp::Monitor { reg: r, .. } => out.push(reg(*r)?),
    }
    Ok(out)
}

/// Encode `SEC_VMP_DISPATCH` plaintext: 16-byte header
/// (slice_count, slices_off, entry_count, entries_off), 16-byte
/// slices, then 8-byte entries sorted by receiver pool type
/// index inside each slice.
fn encode_dispatch(slices: &[DispatchSliceSpec], pools: &mut Pools) -> Result<Vec<u8>, EmitError> {
    let mut flat_entries: Vec<(u32, u32)> = Vec::new();
    let mut slice_records: Vec<(u32, u32, u16, u16)> = Vec::new();
    for slice in slices {
        let mut entries: Vec<(u32, u32)> = slice
            .entries
            .iter()
            .map(|entry| {
                (
                    pools.type_desc(&entry.receiver_descriptor),
                    entry.target_vmp_id,
                )
            })
            .collect();
        entries.sort_by_key(|&(receiver, _)| receiver);
        entries.dedup_by_key(|&mut (receiver, _)| receiver);
        let entries_start = u32_of(flat_entries.len())?;
        let entry_len = u16::try_from(entries.len()).map_err(|_| EmitError::SizeOverflow)?;
        flat_entries.extend(entries);
        slice_records.push((
            slice.exact_owner_vmp_id.unwrap_or(u32::MAX),
            entries_start,
            entry_len,
            u16::from(slice.is_final_monomorphic),
        ));
    }
    let slices_off = 16u32;
    let entries_off = slices_off + u32_of(slice_records.len() * 16)?;
    let mut out = Vec::new();
    for value in [
        u32_of(slice_records.len())?,
        slices_off,
        u32_of(flat_entries.len())?,
        entries_off,
    ] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    for (exact, entries_start, entry_len, flags) in slice_records {
        out.extend_from_slice(&exact.to_le_bytes());
        out.extend_from_slice(&entries_start.to_le_bytes());
        out.extend_from_slice(&entry_len.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    for (receiver, target) in flat_entries {
        out.extend_from_slice(&receiver.to_le_bytes());
        out.extend_from_slice(&target.to_le_bytes());
    }
    Ok(out)
}

/// Emit the VMP sections for extracted methods (§7) without a
/// dispatch table: every pool method carries
/// `dispatch_idx_plus_1 = 0` and calls take the JNI path.
pub fn emit_sections(
    methods: &[ExtractedMethod],
    symbols: &dyn Symbols,
    perm: &OpcodePermutation,
) -> Result<EmittedSections, EmitError> {
    emit_sections_with_dispatch(methods, symbols, perm, None)
}

/// Emit the VMP sections, resolving each pool method reference
/// against the closed-world index when one is supplied. Pool
/// indices in IR (DEX string/type/field/method indices) are
/// resolved through `symbols` into deduplicated pool entries.
pub fn emit_sections_with_dispatch(
    methods: &[ExtractedMethod],
    symbols: &dyn Symbols,
    perm: &OpcodePermutation,
    world: Option<&ClosedWorldIndex>,
) -> Result<EmittedSections, EmitError> {
    let mut pools = Pools::default();
    // Pass 1: collect pool entries.
    let mut declaring: Vec<u32> = Vec::new();
    for m in methods {
        declaring.push(match &m.declaring_class_descriptor {
            Some(desc) => pools.type_desc(desc),
            None => pools.type_desc("Ljava/lang/Object;"),
        });
        for instr in &m.instrs {
            match &instr.op {
                IrOp::ConstString { string_idx, .. } => {
                    pools.dex_string(symbols, *string_idx)?;
                }
                IrOp::ConstClass { type_idx, .. }
                | IrOp::NewInstance { type_idx, .. }
                | IrOp::CheckCast { type_idx, .. }
                | IrOp::InstanceOf { type_idx, .. }
                | IrOp::NewArray { type_idx, .. }
                | IrOp::FilledNewArray { type_idx, .. } => {
                    pools.dex_type(symbols, *type_idx)?;
                }
                IrOp::NewObject {
                    type_idx,
                    method_idx,
                    ..
                } => {
                    pools.dex_type(symbols, *type_idx)?;
                    pools.method(symbols, *method_idx, InvokeKind::Direct)?;
                }
                IrOp::FieldGet { field_idx, obj, .. } | IrOp::FieldPut { field_idx, obj, .. } => {
                    pools.field(symbols, *field_idx, obj.is_none())?;
                }
                IrOp::Invoke {
                    kind, method_idx, ..
                } => {
                    pools.method(symbols, *method_idx, *kind)?;
                }
                _ => {}
            }
        }
        for t in &m.tries {
            if let Some(type_idx) = t.catch_type_idx {
                pools.dex_type(symbols, type_idx)?;
            }
        }
    }

    // Dispatch resolution: one deduplicated slice per distinct
    // pool method reference that can enter a protected method.
    // Receiver descriptors become pool types here, after pass 1,
    // so declaring-class indices assigned above stay stable.
    let mut dispatch: Option<Vec<u8>> = None;
    if let Some(world) = world {
        let mut slices: Vec<DispatchSliceSpec> = Vec::new();
        let mut slice_by_key: BTreeMap<(String, String, String), u32> = BTreeMap::new();
        for (pool_idx, key) in pools.method_keys.clone().iter().enumerate() {
            let slice_idx = match slice_by_key.get(key) {
                Some(&idx) => Some(idx),
                None => match world.resolve_dispatch(&key.0, &key.1, &key.2) {
                    Some(spec) => {
                        let idx = slices.len() as u32;
                        slices.push(spec);
                        slice_by_key.insert(key.clone(), idx);
                        Some(idx)
                    }
                    None => None,
                },
            };
            if let Some(idx) = slice_idx {
                pools.methods[pool_idx].6 = idx + 1;
            }
        }
        if !slices.is_empty() {
            dispatch = Some(encode_dispatch(&slices, &mut pools)?);
        }
    }

    // Pass 2: encode code with orig_pc -> vmp_pc relocation.
    let mut inputs: Vec<VmpMethodInput> = Vec::new();
    for (mi, m) in methods.iter().enumerate() {
        let dummy = |_: usize| Ok(0i32);
        let mut lengths = Vec::with_capacity(m.instrs.len());
        for instr in &m.instrs {
            lengths.push(encode_op(&instr.op, perm, &pools, &dummy)?.len());
        }
        let mut pc_map: BTreeMap<usize, usize> = BTreeMap::new();
        let mut vmp_pc = 0usize;
        for (instr, len) in m.instrs.iter().zip(&lengths) {
            pc_map.insert(instr.orig_pc, vmp_pc);
            vmp_pc += len;
        }
        let code_len = vmp_pc;
        let map_pc = |orig: usize| -> Result<usize, EmitError> {
            pc_map
                .get(&orig)
                .copied()
                .ok_or(EmitError::BadTarget { orig_pc: orig })
        };
        // Try-range ends may point past the last instruction.
        let map_end = |orig: usize| -> usize {
            pc_map
                .range(orig..)
                .next()
                .map(|(_, &v)| v)
                .unwrap_or(code_len)
        };
        let mut code = Vec::with_capacity(code_len);
        for instr in &m.instrs {
            let start = *pc_map.get(&instr.orig_pc).unwrap_or(&0);
            let rel = |target: usize| -> Result<i32, EmitError> {
                let t = map_pc(target)?;
                i32::try_from(t as i64 - start as i64).map_err(|_| EmitError::SizeOverflow)
            };
            code.extend_from_slice(&encode_op(&instr.op, perm, &pools, &rel)?);
        }
        let mut tries = Vec::new();
        for t in &m.tries {
            tries.push(TryEntry {
                start_pc: u32_of(map_pc(t.start_pc)?)?,
                end_pc: u32_of(map_end(t.end_pc))?,
                handler_pc: u32_of(map_pc(t.handler_pc)?)?,
                catch_type_idx: match t.catch_type_idx {
                    Some(idx) => pools.dex_type_map[&idx],
                    None => u32::MAX,
                },
            });
        }
        let mut flags = 0u16;
        if m.is_static {
            flags |= 1;
        }
        if m.has_string_uninit {
            flags |= 2;
        }
        if m.is_synchronized {
            flags |= 4;
        }
        inputs.push(VmpMethodInput {
            declaring_class_idx: declaring[mi],
            registers_size: m.registers_size,
            ins_size: m.ins_size,
            flags,
            ret_kind: ValueKind::of_descriptor(&m.return_descriptor).code(),
            param_kinds: m
                .param_descriptors
                .iter()
                .map(|p| ValueKind::of_descriptor(p).code())
                .collect(),
            code,
            tries,
        });
    }

    Ok(EmittedSections {
        isa: perm.decode_table().to_vec(),
        pools: pools.encode()?,
        methods: encode_vmp_methods(&inputs)?,
        dispatch,
    })
}

/// Emit sections and seal them into an AEAD SHLD container.
pub fn emit_container(
    methods: &[ExtractedMethod],
    symbols: &dyn Symbols,
    perm: &OpcodePermutation,
    header: ShldHeader,
    key: &[u8; 32],
) -> Result<Vec<u8>, EmitError> {
    let sections = emit_sections(methods, symbols, perm)?;
    let mut inputs = vec![
        SectionInput {
            section_type: isa::section::VMP_ISA,
            flags: 0,
            plaintext: sections.isa,
        },
        SectionInput {
            section_type: isa::section::VMP_POOLS,
            flags: 0,
            plaintext: sections.pools,
        },
        SectionInput {
            section_type: isa::section::VMP_METHODS,
            flags: 0,
            plaintext: sections.methods,
        },
    ];
    if let Some(dispatch) = sections.dispatch {
        inputs.push(SectionInput {
            section_type: isa::section::VMP_DISPATCH,
            flags: 0,
            plaintext: dispatch,
        });
    }
    Ok(encode_container(header, &inputs, key)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractor::{FieldSig, IrInstr, IrTry, MethodSig};
    use shield_core::shld::container::decode_and_decrypt_container;

    struct Syms;
    impl Symbols for Syms {
        fn method(&self, idx: u32) -> Option<MethodSig> {
            (idx == 3).then(|| MethodSig {
                class_descriptor: "Lx/A;".into(),
                name: "id".into(),
                params: vec!["I".into()],
                return_descriptor: "I".into(),
            })
        }
        fn type_descriptor(&self, idx: u32) -> Option<String> {
            (idx == 1).then(|| "Lx/A;".to_string())
        }
        fn field_descriptor(&self, idx: u32) -> Option<String> {
            (idx == 0).then(|| "Z".to_string())
        }
        fn field(&self, idx: u32) -> Option<FieldSig> {
            (idx == 0).then(|| FieldSig {
                class_descriptor: "Lx/A;".into(),
                name: "flag".into(),
                descriptor: "Z".into(),
            })
        }
        fn string_value(&self, idx: u32) -> Option<String> {
            (idx == 7).then(|| "hello".to_string())
        }
        fn string_mutf8(&self, idx: u32) -> Option<Vec<u8>> {
            // Two distinct unpaired-surrogate constants; their
            // decoded forms both collapse to U+FFFD.
            match idx {
                8 => Some(vec![0xed, 0xa0, 0x80]),
                9 => Some(vec![0xed, 0xb0, 0x80]),
                _ => self.string_value(idx).map(|v| encode_mutf8(&v)),
            }
        }
    }

    fn method() -> ExtractedMethod {
        use crate::extractor::{BinKind, BinOp};
        ExtractedMethod {
            registers_size: 3,
            ins_size: 1,
            is_static: true,
            is_synchronized: false,
            declaring_class_descriptor: Some("Lx/A;".into()),
            param_descriptors: vec!["I".into()],
            return_descriptor: "I".into(),
            has_string_uninit: false,
            instrs: vec![
                IrInstr {
                    orig_pc: 0,
                    op: IrOp::ConstString {
                        dst: 0,
                        string_idx: 7,
                    },
                },
                IrInstr {
                    orig_pc: 2,
                    op: IrOp::FieldGet {
                        kind: ValueKind::Bool,
                        field_idx: 0,
                        obj: None,
                        dst: 1,
                    },
                },
                IrInstr {
                    orig_pc: 4,
                    op: IrOp::BinOp {
                        kind: BinKind::I32,
                        op: BinOp::Add,
                        dst: 2,
                        lhs: Operand::Reg(2),
                        rhs: Operand::Imm(1),
                    },
                },
                IrInstr {
                    orig_pc: 6,
                    op: IrOp::If {
                        obj: false,
                        zero: true,
                        cond: 3,
                        lhs: 2,
                        rhs: None,
                        target_pc: 4,
                    },
                },
                IrInstr {
                    orig_pc: 9,
                    op: IrOp::Invoke {
                        kind: InvokeKind::Static,
                        method_idx: 3,
                        args: vec![2],
                    },
                },
                IrInstr {
                    orig_pc: 12,
                    op: IrOp::MoveResult {
                        kind: crate::extractor::RegType::Scalar32,
                        dst: 0,
                    },
                },
                IrInstr {
                    orig_pc: 13,
                    op: IrOp::Return {
                        kind: crate::extractor::RegType::Scalar32,
                        src: 0,
                    },
                },
            ],
            tries: vec![IrTry {
                start_pc: 9,
                end_pc: 12,
                handler_pc: 13,
                catch_type_idx: None,
            }],
        }
    }

    fn u32_at(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    }

    #[test]
    fn emit_sections_pools_and_relocation() {
        let perm = OpcodePermutation::identity();
        let s = emit_sections(&[method()], &Syms, &perm).unwrap();
        assert_eq!(s.isa.len(), 256);
        // pools: strings hello, Lx/A;, x/A, flag, Z, id, (I)I = 7
        assert_eq!(u32_at(&s.pools, 0), 7);
        assert_eq!(u32_at(&s.pools, 4), 1); // types
        assert_eq!(u32_at(&s.pools, 8), 1); // fields
        assert_eq!(u32_at(&s.pools, 12), 1); // methods
        assert!(s.pools.windows(6).any(|w| w == b"hello\0"));
        // methods header
        assert_eq!(u32_at(&s.methods, 0), 1);
        let code_off = u32_at(&s.methods, 16) as usize;
        let code_len = u32_at(&s.methods, 20) as usize;
        let code = &s.methods[code_off..code_off + code_len];
        // const-string dst0 pool0; sget dst1 field0 kind bool(1)
        assert_eq!(&code[0..6], &[0x07, 0, 2, 0, 0, 0]); // hello is string pool 2
        assert_eq!(&code[6..13], &[0x62, 1, 0, 0, 0, 0, 1]);
        // bin_imm at 13: op dst reg imm subop side
        assert_eq!(code[13], 0x43);
        // if at 22: op lhs cond rel -> back to 13, rel = -9
        assert_eq!(code[22], 0x16);
        let rel = i32::from_le_bytes(code[25..29].try_into().unwrap());
        assert_eq!(rel, -9);
        // try entry relocated: start=invoke pc, handler=return pc
        let try_off = u32_at(&s.methods, 24) as usize;
        assert_eq!(u32_at(&s.methods, try_off), 29);
        assert_eq!(u32_at(&s.methods, try_off + 12), u32::MAX);
    }

    #[test]
    fn emit_container_roundtrip_and_missing_symbol() {
        let perm = OpcodePermutation::from_seed(42);
        let key = [7u8; 32];
        let bytes = emit_container(
            &[method()],
            &Syms,
            &perm,
            ShldHeader::new([1; 12], *b"TEST", 0, 1),
            &key,
        )
        .unwrap();
        let dec = decode_and_decrypt_container(&bytes, &key).unwrap();
        assert_eq!(dec.sections.len(), 3);
        assert_eq!(
            dec.find_section(isa::section::VMP_ISA)
                .unwrap()
                .plaintext
                .len(),
            256
        );
        // permuted wire op decodes back to CONST_STR
        let methods = &dec
            .find_section(isa::section::VMP_METHODS)
            .unwrap()
            .plaintext;
        let code_off = u32_at(methods, 16) as usize;
        assert_eq!(perm.decode(methods[code_off]), 0x07);
        // missing string symbol is an explicit error
        let mut m = method();
        m.instrs[0].op = IrOp::ConstString {
            dst: 0,
            string_idx: 99,
        };
        assert!(matches!(
            emit_sections(&[m], &Syms, &perm),
            Err(EmitError::MissingSymbol {
                what: "string",
                index: 99
            })
        ));
    }
    #[test]
    fn emit_pool_preserves_unpaired_surrogate_bytes() {
        let mut m = method();
        m.instrs[0].op = IrOp::ConstString {
            dst: 0,
            string_idx: 8,
        };
        m.instrs.insert(
            1,
            IrInstr {
                orig_pc: 3,
                op: IrOp::ConstString {
                    dst: 0,
                    string_idx: 9,
                },
            },
        );
        let s = emit_sections(&[m], &Syms, &OpcodePermutation::identity()).unwrap();
        // Raw bytes reach the pool verbatim and stay distinct;
        // the U+FFFD encoding must not appear.
        assert!(s.pools.windows(4).any(|w| w == [0xed, 0xa0, 0x80, 0]));
        assert!(s.pools.windows(4).any(|w| w == [0xed, 0xb0, 0x80, 0]));
        assert!(!s.pools.windows(3).any(|w| w == [0xef, 0xbf, 0xbd]));
    }
    #[test]
    fn emit_dispatch_slice_and_synchronized_flag() {
        let perm = OpcodePermutation::identity();
        // Without a world index there is no dispatch section and
        // the pool method carries dispatch_idx_plus_1 = 0.
        let plain = emit_sections(&[method()], &Syms, &perm).unwrap();
        assert!(plain.dispatch.is_none());
        let method_tbl = u32_at(&plain.pools, 28) as usize;
        assert_eq!(u32_at(&plain.pools, method_tbl + 20), 0);

        // The fixture method invokes Lx/A;.id(I)I; registering it
        // as protected method 0 yields one slice whose exact
        // target and sole receiver entry both point at it.
        let mut world = ClosedWorldIndex::new(&[]);
        world.register_protected("Lx/A;", "id", "(I)I", 0);
        let mut sync_method = method();
        sync_method.is_synchronized = true;
        let s = emit_sections_with_dispatch(&[sync_method], &Syms, &perm, Some(&world)).unwrap();
        let dispatch = s.dispatch.expect("dispatch section emitted");
        assert_eq!(u32_at(&dispatch, 0), 1); // slice_count
        assert_eq!(u32_at(&dispatch, 4), 16); // slices_off
        assert_eq!(u32_at(&dispatch, 8), 1); // entry_count
        assert_eq!(u32_at(&dispatch, 12), 32); // entries_off
        assert_eq!(u32_at(&dispatch, 16), 0); // exact_owner_vmp_id
        assert_eq!(u32_at(&dispatch, 20), 0); // entries_start
        assert_eq!(u16::from_le_bytes(dispatch[24..26].try_into().unwrap()), 1); // entry_len
        assert_eq!(u32_at(&dispatch, 36), 0); // entry target_vmp_id
        let method_tbl = u32_at(&s.pools, 28) as usize;
        assert_eq!(u32_at(&s.pools, method_tbl + 20), 1);
        // MethodMeta.flags bit 2 (synchronized) at dir + 26,
        // alongside bit 0 (static).
        let dir_off = u32_at(&s.methods, 4) as usize;
        let flags = u16::from_le_bytes(s.methods[dir_off + 26..dir_off + 28].try_into().unwrap());
        assert_eq!(flags, 0x0001 | 0x0004);
    }
}
