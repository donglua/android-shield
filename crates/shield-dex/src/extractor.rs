//! Pass 2 extraction (`docs/shield-dex.md` §5): basic-block CFG
//! construction, lightweight forward type inference, and canonical
//! VMP IR lowering.
//!
//! Register numbering is preserved 1:1 with the Dalvik code item
//! (§5.1); wide values live in the starting slot and the following
//! slot is left untouched. The IR is a structured enum carrying
//! precise value kinds ([`ValueKind`], [`BinKind`]); byte emission
//! to the three SHLD VMP sections lives in [`crate::shld_emit`].

use std::collections::BTreeMap;
use std::fmt;

use crate::model::{CodeItem, DexFile};
use crate::opcode::{self, Instruction, OpcodeError, PayloadKind};
use crate::rules::SkipReason;

/// Why extraction of one method failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractError {
    /// Instruction stream cannot be scanned (unknown opcode, bad
    /// payload, truncation).
    Scan(OpcodeError),
    /// Structurally malformed code: branch or handler target is not
    /// an instruction boundary, switch/fill-array payload mismatch,
    /// register operand out of range, and similar.
    Malformed { pc: usize, reason: &'static str },
    /// Method is not virtualizable; carries the §4.3 skip reason.
    Skip(SkipReason),
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtractError::Scan(e) => write!(f, "{e}"),
            ExtractError::Malformed { pc, reason } => {
                write!(f, "malformed code at pc {pc}: {reason}")
            }
            ExtractError::Skip(r) => write!(f, "method skipped: {}", r.as_str()),
        }
    }
}

impl std::error::Error for ExtractError {}

impl From<OpcodeError> for ExtractError {
    fn from(e: OpcodeError) -> Self {
        ExtractError::Scan(e)
    }
}

fn malformed(pc: usize, reason: &'static str) -> ExtractError {
    ExtractError::Malformed { pc, reason }
}

/// Decoded register operands of one instruction, in format order.
/// For `35c`/`3rc` invoke-style formats this is the argument list.
pub(crate) fn decode_regs(insns: &[u16], insn: &Instruction) -> Vec<u16> {
    let pc = insn.pc;
    let unit = insns[pc];
    let a8 = unit >> 8;
    let a4 = (unit >> 8) & 0xf;
    let b4 = (unit >> 12) & 0xf;
    match insn.opcode {
        // 12x: A (bits 8-11), B (bits 12-15)
        0x01 | 0x04 | 0x07 | 0x21 | 0x7b..=0x8f | 0xb0..=0xcf => vec![a4, b4],
        // 11n / 11x: A only
        0x12 => vec![a4],
        // 11x: move-result*, move-exception, return*, monitor-*,
        // throw. Omitting 0x0a..=0x0d here silently lowered every
        // move-result/move-exception destination to v0.
        0x0a..=0x11 | 0x1d | 0x1e | 0x27 => vec![a8],
        // 22x: AA, BBBB
        0x02 | 0x05 | 0x08 => vec![a8, insns[pc + 1]],
        // 32x: AAAA, BBBB
        0x03 | 0x06 | 0x09 => vec![insns[pc + 1], insns[pc + 2]],
        // 21t/21s/21h/21c/31i/31t/31c/51l: AA only (second operand is
        // an immediate, index, or payload offset)
        0x13..=0x1c | 0x1f | 0x22 | 0x26 | 0x2b | 0x2c | 0x38..=0x3d | 0x60..=0x6d => vec![a8],
        // 23x: AA, BB, CC
        0x2d..=0x31 | 0x44..=0x51 | 0x90..=0xaf => {
            vec![a8, (insns[pc + 1] & 0xff), (insns[pc + 1] >> 8)]
        }
        // 22b: AA, BB, imm8
        0xd8..=0xe2 => vec![a8, (insns[pc + 1] & 0xff)],
        // 22t/22s/22c: A, B nibbles
        0x20 | 0x23 | 0x32..=0x37 | 0x52..=0x5f | 0xd0..=0xd7 => vec![a4, b4],
        // 35c: count in bits 12-15, G in bits 8-11, C..F nibbles in
        // the third code unit; argument order is C, D, E, F, G.
        0x24 | 0x6e..=0x72 | 0xfc => {
            let count = ((unit >> 12) & 0xf) as usize;
            let w = insns[pc + 2];
            let mut regs = vec![
                (w & 0xf),
                ((w >> 4) & 0xf),
                ((w >> 8) & 0xf),
                ((w >> 12) & 0xf),
                a4,
            ];
            regs.truncate(count);
            regs
        }
        // 3rc: AA = count, CCCC = first register
        0x25 | 0x74..=0x78 | 0xfd => {
            let start = insns[pc + 2];
            (0..a8).map(|i| start + i).collect()
        }
        // 45cc/4rcc are unsupported in phase 1; decode like 35c/3rc
        // so scanning stays total, lowering rejects them.
        0xfa => {
            let count = ((unit >> 12) & 0xf) as usize;
            let w = insns[pc + 2];
            let mut regs = vec![
                (w & 0xf),
                ((w >> 4) & 0xf),
                ((w >> 8) & 0xf),
                ((w >> 12) & 0xf),
                a4,
            ];
            regs.truncate(count);
            regs
        }
        0xfb => {
            let start = insns[pc + 2];
            (0..a8).map(|i| start + i).collect()
        }
        // 10x/10t/20t/30t and payloads: no register operands
        _ => Vec::new(),
    }
}

/// Sign-extended immediate of a `11n`/`21s`/`22s`/`22b` instruction.
pub(crate) fn decode_imm(insns: &[u16], insn: &Instruction) -> i32 {
    let pc = insn.pc;
    match insn.opcode {
        0x12 => {
            let v = ((insns[pc] >> 12) & 0xf) as i32;
            if v >= 8 {
                v - 16
            } else {
                v
            }
        }
        0xd8..=0xe2 => (insns[pc + 1] >> 8) as u8 as i8 as i32,
        _ => insns[pc + 1] as i16 as i32,
    }
}

/// 32-bit immediate/index payload of `31i`/`31t`/`31c` (units 2-3).
pub(crate) fn decode_u32(insns: &[u16], pc: usize) -> u32 {
    insns[pc + 1] as u32 | ((insns[pc + 2] as u32) << 16)
}

/// Branch target pc of a goto/if instruction, if it is one.
pub(crate) fn branch_target(insns: &[u16], insn: &Instruction) -> Option<i64> {
    let pc = insn.pc as i64;
    let off = match insn.opcode {
        0x28 => (*insns.get(insn.pc)? >> 8) as u8 as i8 as i64,
        0x29 | 0x32..=0x3d => *insns.get(insn.pc + 1)? as i16 as i64,
        0x2a => {
            if insn.pc + 2 >= insns.len() {
                return None;
            }
            decode_u32(insns, insn.pc) as i32 as i64
        }
        _ => return None,
    };
    Some(pc + off)
}

fn is_unconditional_branch(op: u8) -> bool {
    matches!(op, 0x28..=0x2a)
}
fn is_conditional_branch(op: u8) -> bool {
    matches!(op, 0x32..=0x3d)
}
fn is_switch(op: u8) -> bool {
    matches!(op, 0x2b | 0x2c)
}
fn is_terminal(op: u8) -> bool {
    // return-void/return/return-wide/return-object, throw
    matches!(op, 0x0e..=0x11 | 0x27)
}

/// One CFG edge out of a basic block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    Fallthrough,
    Branch,
    /// Switch case with its key.
    SwitchCase(i32),
    SwitchDefault,
    /// Exception edge to a catch handler entry.
    Exception,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Successor {
    pub target_pc: usize,
    pub kind: EdgeKind,
}

/// One basic block: `[start_pc, end_pc)` in code units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicBlock {
    pub start_pc: usize,
    pub end_pc: usize,
    pub successors: Vec<Successor>,
    /// Reachable from the entry block (exception edges included).
    pub reachable: bool,
}

/// Control-flow graph of one method body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cfg {
    /// All scanned instructions and payloads, in pc order.
    pub instructions: Vec<Instruction>,
    /// Blocks in start-pc order.
    pub blocks: Vec<BasicBlock>,
}

impl Cfg {
    /// Block index containing `pc`, if `pc` is inside a block.
    pub fn block_index_of(&self, pc: usize) -> Option<usize> {
        self.blocks
            .binary_search_by(|b| {
                if pc < b.start_pc {
                    std::cmp::Ordering::Greater
                } else if pc >= b.end_pc {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()
    }
}

/// Switch payload entries of the switch instruction at `pc`:
/// `(key, target_pc)` pairs in payload order (packed-switch keys are
/// ascending by construction; sparse-switch keys are stored sorted).
pub fn switch_cases(insns: &[u16], insn: &Instruction) -> Result<Vec<(i32, usize)>, ExtractError> {
    let payload_pc = insn.pc as i64 + decode_u32(insns, insn.pc) as i32 as i64;
    let want = if insn.opcode == 0x2b {
        PayloadKind::PackedSwitch
    } else {
        PayloadKind::SparseSwitch
    };
    let payload_pc = check_payload(insns, insn.pc, payload_pc, want)?;
    if payload_pc + 2 > insns.len() {
        return Err(malformed(insn.pc, "switch payload truncated"));
    }
    let size = insns[payload_pc + 1] as usize;
    let mut out = Vec::with_capacity(size);
    if want == PayloadKind::PackedSwitch {
        let end = payload_pc
            .checked_add(4)
            .and_then(|base| size.checked_mul(2).and_then(|n| base.checked_add(n)));
        if !matches!(end, Some(e) if e <= insns.len()) {
            return Err(malformed(insn.pc, "packed-switch payload truncated"));
        }
        let first_key = decode_u32(insns, payload_pc + 1) as i32;
        for i in 0..size {
            let off = decode_u32(insns, payload_pc + 3 + i * 2) as i32;
            out.push((first_key.wrapping_add(i as i32), target(insn.pc, off)?));
        }
    } else {
        let end = payload_pc
            .checked_add(2)
            .and_then(|base| size.checked_mul(4).and_then(|n| base.checked_add(n)));
        if !matches!(end, Some(e) if e <= insns.len()) {
            return Err(malformed(insn.pc, "sparse-switch payload truncated"));
        }
        for i in 0..size {
            let key = decode_u32(insns, payload_pc + 1 + i * 2) as i32;
            let off = decode_u32(insns, payload_pc + 1 + size * 2 + i * 2) as i32;
            out.push((key, target(insn.pc, off)?));
        }
    }
    Ok(out)
}

fn target(pc: usize, off: i32) -> Result<usize, ExtractError> {
    let t = pc as i64 + off as i64;
    if t < 0 {
        return Err(malformed(pc, "branch target before start of insns"));
    }
    Ok(t as usize)
}

fn check_payload(
    insns: &[u16],
    pc: usize,
    payload_pc: i64,
    want: PayloadKind,
) -> Result<usize, ExtractError> {
    if payload_pc < 0 || payload_pc as usize >= insns.len() {
        return Err(malformed(pc, "payload offset out of range"));
    }
    let payload_pc = payload_pc as usize;
    let ident = match want {
        PayloadKind::PackedSwitch => 0x0100,
        PayloadKind::SparseSwitch => 0x0200,
        PayloadKind::FillArrayData => 0x0300,
    };
    if insns[payload_pc] != ident {
        return Err(malformed(pc, "payload identifier mismatch"));
    }
    Ok(payload_pc)
}

/// Build the CFG of one `code_item`.
///
/// Leaders are the entry pc, every branch/switch target, the
/// fallthrough after a branch, switch, return, or throw, every catch
/// handler entry, and try-range boundaries (so exception edges attach
/// to exactly the covered blocks). Branch, switch, and handler
/// targets must land on instruction boundaries; payloads are never
/// valid targets. Unreachable blocks are kept and flagged.
pub fn build_cfg(code: &CodeItem) -> Result<Cfg, ExtractError> {
    let insns = &code.insns;
    let instructions = opcode::scan(insns)?;
    let boundaries: std::collections::BTreeSet<usize> = instructions
        .iter()
        .filter(|i| i.payload.is_none())
        .map(|i| i.pc)
        .collect();
    let check_target = |from: usize, t: i64| -> Result<usize, ExtractError> {
        if t < 0 || !boundaries.contains(&(t as usize)) {
            return Err(malformed(
                from,
                "branch target is not an instruction boundary",
            ));
        }
        Ok(t as usize)
    };

    let mut leaders = std::collections::BTreeSet::new();
    if !instructions.is_empty() {
        leaders.insert(0usize);
    }
    // Per-instruction control successors (excluding exception edges).
    let mut flow: BTreeMap<usize, Vec<Successor>> = BTreeMap::new();
    for insn in &instructions {
        if insn.payload.is_some() {
            continue;
        }
        let next = insn.pc + insn.len;
        let mut succ = Vec::new();
        if is_unconditional_branch(insn.opcode) {
            let target = branch_target(insns, insn)
                .ok_or_else(|| malformed(insn.pc, "missing branch target"))?;
            let t = check_target(insn.pc, target)?;
            leaders.insert(t);
            succ.push(Successor {
                target_pc: t,
                kind: EdgeKind::Branch,
            });
        } else if is_conditional_branch(insn.opcode) {
            let target = branch_target(insns, insn)
                .ok_or_else(|| malformed(insn.pc, "missing branch target"))?;
            let t = check_target(insn.pc, target)?;
            leaders.insert(t);
            succ.push(Successor {
                target_pc: t,
                kind: EdgeKind::Branch,
            });
            if next < insns.len() {
                leaders.insert(next);
                succ.push(Successor {
                    target_pc: next,
                    kind: EdgeKind::Fallthrough,
                });
            }
        } else if is_switch(insn.opcode) {
            for (key, t) in switch_cases(insns, insn)? {
                let t = check_target(insn.pc, t as i64)?;
                leaders.insert(t);
                succ.push(Successor {
                    target_pc: t,
                    kind: EdgeKind::SwitchCase(key),
                });
            }
            if next < insns.len() {
                leaders.insert(next);
                succ.push(Successor {
                    target_pc: next,
                    kind: EdgeKind::SwitchDefault,
                });
            }
        } else if is_terminal(insn.opcode) {
            if next < insns.len() {
                leaders.insert(next);
            }
        } else if next < insns.len() {
            succ.push(Successor {
                target_pc: next,
                kind: EdgeKind::Fallthrough,
            });
        }
        flow.insert(insn.pc, succ);
    }
    // Try ranges and handler entries.
    let mut handler_pcs = Vec::new();
    for try_item in &code.tries {
        let start = try_item.start_addr as usize;
        let end = start + try_item.insn_count as usize;
        if boundaries.contains(&start) {
            leaders.insert(start);
        }
        if end < insns.len() && boundaries.contains(&end) {
            leaders.insert(end);
        }
    }
    for handler in &code.handlers {
        for &(_, addr) in &handler.pairs {
            handler_pcs.push(addr as usize);
        }
        if let Some(addr) = handler.catch_all_addr {
            handler_pcs.push(addr as usize);
        }
    }
    for &addr in &handler_pcs {
        if !boundaries.contains(&addr) {
            return Err(malformed(
                addr,
                "handler address is not an instruction boundary",
            ));
        }
        leaders.insert(addr);
    }

    // Partition into blocks at leaders. A leader inside a payload
    // cannot occur: targets were boundary-checked and try boundaries
    // are only inserted on boundaries.
    let leader_list: Vec<usize> = leaders.into_iter().collect();
    let mut blocks: Vec<BasicBlock> = Vec::with_capacity(leader_list.len());
    for (i, &start) in leader_list.iter().enumerate() {
        let end = leader_list.get(i + 1).copied().unwrap_or(insns.len());
        blocks.push(BasicBlock {
            start_pc: start,
            end_pc: end,
            successors: Vec::new(),
            reachable: false,
        });
    }
    // Block successors come from the block's last real instruction,
    // plus exception edges for blocks covered by a try range.
    for block in &mut blocks {
        let last = instructions
            .iter()
            .rev()
            .find(|i| i.payload.is_none() && i.pc >= block.start_pc && i.pc < block.end_pc);
        if let Some(last) = last {
            if let Some(succ) = flow.get(&last.pc) {
                block.successors = succ.clone();
            }
        }
        for try_item in &code.tries {
            let start = try_item.start_addr as usize;
            let end = start + try_item.insn_count as usize;
            if block.start_pc >= start && block.start_pc < end {
                if let Some(handler) = code
                    .handlers
                    .iter()
                    .find(|h| h.offset == try_item.handler_off as u32)
                {
                    let mut addrs: Vec<usize> =
                        handler.pairs.iter().map(|&(_, a)| a as usize).collect();
                    if let Some(a) = handler.catch_all_addr {
                        addrs.push(a as usize);
                    }
                    for addr in addrs {
                        let s = Successor {
                            target_pc: addr,
                            kind: EdgeKind::Exception,
                        };
                        if !block.successors.contains(&s) {
                            block.successors.push(s);
                        }
                    }
                }
            }
        }
    }
    // Reachability from the entry block.
    if !blocks.is_empty() {
        let index_of: BTreeMap<usize, usize> = blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start_pc, i))
            .collect();
        let mut stack = vec![0usize];
        blocks[0].reachable = true;
        while let Some(bi) = stack.pop() {
            for succ in blocks[bi].successors.clone() {
                if let Some(&ti) = index_of.get(&succ.target_pc) {
                    if !blocks[ti].reachable {
                        blocks[ti].reachable = true;
                        stack.push(ti);
                    }
                }
            }
        }
    }
    Ok(Cfg {
        instructions,
        blocks,
    })
}

/// Abstract slot state for forward type inference (§5.2).
/// `NullConst` carries the defining pc so two different
/// `const/4 v, 0` definitions in one register are not conflated;
/// `u32::MAX` marks a merge of several definitions. `Conflict` is
/// the join of incompatible states (for example a null constant
/// merged with a scalar), which §4.3 reports as
/// `AMBIGUOUS_ZERO_TYPE` when a null constant is involved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegType {
    Unknown,
    Scalar32,
    Scalar64,
    Ref,
    NullConst(u32),
    UninitializedString(u32),
    Conflict,
}

impl RegType {
    fn join(self, other: RegType, flags: &mut AnalysisFlags) -> RegType {
        use RegType::*;
        match (self, other) {
            (Unknown, x) | (x, Unknown) => x,
            (a, b) if a == b => a,
            (NullConst(_), Ref) | (Ref, NullConst(_)) => Ref,
            (NullConst(_), NullConst(_)) => NullConst(u32::MAX),
            // Null merged with a scalar is only ambiguous if the
            // merged value is later consumed as a reference; the
            // recording pass flags that (a loop counter starting
            // at const/4 0 merges exactly like this and is fine).
            (NullConst(_), Scalar32) | (Scalar32, NullConst(_)) => Conflict,
            (UninitializedString(_), _) | (_, UninitializedString(_)) => {
                flags.string_unpairable = true;
                Conflict
            }
            _ => Conflict,
        }
    }

    /// Type of a value with this descriptor (`V` maps to `Unknown`;
    /// void is handled by callers that care).
    pub fn of_descriptor(desc: &str) -> RegType {
        match desc.as_bytes().first() {
            Some(b'J') | Some(b'D') => RegType::Scalar64,
            Some(b'L') | Some(b'[') => RegType::Ref,
            Some(b'V') => RegType::Unknown,
            _ => RegType::Scalar32,
        }
    }

    fn is_wide_descriptor(desc: &str) -> bool {
        matches!(desc.as_bytes().first(), Some(b'J') | Some(b'D'))
    }
}

#[derive(Default)]
struct AnalysisFlags {
    ambiguous_zero: bool,
    string_unpairable: bool,
}

/// Resolved method reference for inference and lowering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSig {
    pub class_descriptor: String,
    pub name: String,
    pub params: Vec<String>,
    pub return_descriptor: String,
}

/// Symbol lookup the extractor needs beyond the code item itself.
/// Implemented for [`DexFile`]; tests provide table-backed symbols.
/// Resolved field reference for pool emission (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSig {
    pub class_descriptor: String,
    pub name: String,
    pub descriptor: String,
}

pub trait Symbols {
    fn method(&self, method_idx: u32) -> Option<MethodSig>;
    fn type_descriptor(&self, type_idx: u32) -> Option<String>;
    fn field_descriptor(&self, field_idx: u32) -> Option<String>;
    /// Full field reference; default derives nothing (emission
    /// then fails explicitly rather than guessing).
    fn field(&self, _field_idx: u32) -> Option<FieldSig> {
        None
    }
    /// String constant value by DEX string index.
    fn string_value(&self, _string_idx: u32) -> Option<String> {
        None
    }
    /// Raw MUTF-8 bytes of a string constant. The pool must carry
    /// these verbatim: the decoded form rewrites unpaired
    /// surrogates to U+FFFD, which would corrupt the constant and
    /// collide distinct constants. Default derives from the
    /// decoded value (exact when no unpaired surrogate exists).
    fn string_mutf8(&self, string_idx: u32) -> Option<Vec<u8>> {
        self.string_value(string_idx)
            .map(|v| crate::mutf8::encode_mutf8(&v))
    }
}

impl Symbols for DexFile {
    fn method(&self, method_idx: u32) -> Option<MethodSig> {
        let m = self.methods.get(method_idx as usize)?;
        let proto = self.protos.get(m.proto_idx as usize)?;
        Some(MethodSig {
            class_descriptor: self.type_descriptor(m.class_idx as u32)?.to_string(),
            name: self.string(m.name_idx)?.to_string(),
            params: proto
                .parameters
                .iter()
                .map(|&t| self.type_descriptor(t as u32).map(str::to_string))
                .collect::<Option<Vec<_>>>()?,
            return_descriptor: self.type_descriptor(proto.return_type_idx)?.to_string(),
        })
    }
    fn type_descriptor(&self, type_idx: u32) -> Option<String> {
        DexFile::type_descriptor(self, type_idx).map(str::to_string)
    }
    fn field_descriptor(&self, field_idx: u32) -> Option<String> {
        let f = self.fields.get(field_idx as usize)?;
        self.type_descriptor(f.type_idx as u32).map(str::to_string)
    }
    fn field(&self, field_idx: u32) -> Option<FieldSig> {
        let f = self.fields.get(field_idx as usize)?;
        Some(FieldSig {
            class_descriptor: self.type_descriptor(f.class_idx as u32)?.to_string(),
            name: self.string(f.name_idx)?.to_string(),
            descriptor: self.type_descriptor(f.type_idx as u32)?.to_string(),
        })
    }
    fn string_value(&self, string_idx: u32) -> Option<String> {
        self.string(string_idx).map(str::to_string)
    }
    fn string_mutf8(&self, string_idx: u32) -> Option<Vec<u8>> {
        self.strings
            .get(string_idx as usize)
            .map(|s| s.mutf8.clone())
    }
}

/// Signature of the method being extracted, for entry-state typing
/// (§5.1 parameter slots start at `registers_size - ins_size`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub is_static: bool,
    /// DEX `ACC_SYNCHRONIZED` / `ACC_DECLARED_SYNCHRONIZED`:
    /// direct VMP -> VMP calls bypass the stub ART would lock
    /// around, so the flag travels into `MethodMeta.flags`.
    pub is_synchronized: bool,
    pub this_descriptor: Option<String>,
    pub params: Vec<String>,
    pub return_descriptor: String,
}

/// Result of CFG type inference over one method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeAnalysis {
    pub cfg: Cfg,
    /// Converged entry state per block, parallel to `cfg.blocks`.
    pub block_entry: Vec<Vec<RegType>>,
    /// A `const/4 0` value reaches both scalar and reference
    /// contexts, or merges with a scalar (§4.3
    /// `AMBIGUOUS_ZERO_TYPE`).
    pub ambiguous_zero: bool,
    /// A `new-instance Ljava/lang/String;` cannot be paired with a
    /// unique `<init>` call (§4.3 `STRING_INIT_UNPAIRABLE`).
    pub string_unpairable: bool,
    /// The method contains a non-fused uninitialized-String flow
    /// (`MethodMeta.flags` bit1 in §7.3).
    pub has_string_uninit: bool,
    /// `const/4 v, 0` definition pcs consumed only by reference
    /// contexts; these lower to `CONST_NULL`, all other zero
    /// constants to `CONST_32(0)` (§5.2).
    pub null_ref_only: std::collections::BTreeSet<u32>,
}

#[derive(Clone, PartialEq, Eq)]
struct State {
    regs: Vec<RegType>,
    result: Option<RegType>,
}

impl State {
    fn join(&mut self, other: &State, flags: &mut AnalysisFlags) -> bool {
        let mut changed = false;
        for (a, b) in self.regs.iter_mut().zip(&other.regs) {
            let joined = a.join(*b, flags);
            if joined != *a {
                *a = joined;
                changed = true;
            }
        }
        let result = match (self.result, other.result) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(a.join(b, flags)),
        };
        if result != self.result {
            self.result = result;
            changed = true;
        }
        changed
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UseCtx {
    Scalar32,
    Scalar64,
    Ref,
    Any,
}

#[derive(Default)]
struct Recorder {
    /// NullConst definition pc -> (scalar use, ref use)
    null_uses: BTreeMap<u32, (bool, bool)>,
    string_allocs: std::collections::BTreeSet<u32>,
    string_paired: std::collections::BTreeSet<u32>,
    has_string_uninit: bool,
}

struct Infer<'a> {
    code: &'a CodeItem,
    symbols: &'a dyn Symbols,
    flags: AnalysisFlags,
    recorder: Option<Recorder>,
}

impl Infer<'_> {
    fn reg(&self, state: &State, pc: usize, r: u16) -> Result<RegType, ExtractError> {
        state
            .regs
            .get(r as usize)
            .copied()
            .ok_or_else(|| malformed(pc, "register operand out of range"))
    }

    fn set(&self, state: &mut State, pc: usize, r: u16, t: RegType) -> Result<(), ExtractError> {
        let slot = state
            .regs
            .get_mut(r as usize)
            .ok_or_else(|| malformed(pc, "register operand out of range"))?;
        *slot = t;
        Ok(())
    }

    fn use_reg(
        &mut self,
        state: &State,
        pc: usize,
        r: u16,
        ctx: UseCtx,
    ) -> Result<RegType, ExtractError> {
        let t = self.reg(state, pc, r)?;
        if let Some(rec) = &mut self.recorder {
            match t {
                RegType::NullConst(def) => {
                    let entry = rec.null_uses.entry(def).or_default();
                    match ctx {
                        UseCtx::Scalar32 | UseCtx::Scalar64 => entry.0 = true,
                        UseCtx::Ref => entry.1 = true,
                        UseCtx::Any => {}
                    }
                }
                RegType::Conflict => {
                    if ctx == UseCtx::Ref {
                        self.flags.ambiguous_zero = true;
                    }
                }
                RegType::UninitializedString(site) => {
                    rec.has_string_uninit = true;
                    // Allowed without pairing: move-object (handled by
                    // caller passing Any) and reference comparison.
                    if ctx != UseCtx::Any {
                        self.flags.string_unpairable = true;
                        let _ = site;
                    }
                }
                _ => {}
            }
        }
        Ok(t)
    }

    fn index(&self, pc: usize) -> Result<Vec<(opcode::IndexKind, u32)>, ExtractError> {
        Ok(opcode::index_operands(&self.code.insns, pc)?)
    }

    fn method_sig(&self, pc: usize) -> Result<MethodSig, ExtractError> {
        let idx = self.index(pc)?[0].1;
        self.symbols
            .method(idx)
            .ok_or_else(|| malformed(pc, "method index out of range"))
    }

    /// Transfer one block; returns the exit state.
    fn transfer(
        &mut self,
        block: &BasicBlock,
        entry: &State,
        instructions: &[Instruction],
    ) -> Result<State, ExtractError> {
        let mut state = entry.clone();
        for insn in instructions
            .iter()
            .filter(|i| i.pc >= block.start_pc && i.pc < block.end_pc && i.payload.is_none())
        {
            self.step(&mut state, insn)?;
        }
        Ok(state)
    }

    fn step(&mut self, state: &mut State, insn: &Instruction) -> Result<(), ExtractError> {
        use RegType::*;
        let insns = &self.code.insns;
        let pc = insn.pc;
        let op = insn.opcode;
        let regs = decode_regs(insns, insn);
        let r = |i: usize| regs.get(i).copied().unwrap_or(0);
        match op {
            0x00 => {}
            // move / move-wide / move-object (all widths)
            0x01..=0x09 => {
                let ctx = match op {
                    0x04..=0x06 => UseCtx::Scalar64,
                    0x07..=0x09 => UseCtx::Any,
                    _ => UseCtx::Any,
                };
                let t = self.use_reg(state, pc, r(1), ctx)?;
                let t = if matches!(op, 0x04..=0x06) {
                    Scalar64
                } else {
                    t
                };
                self.set(state, pc, r(0), t)?;
            }
            // move-result / move-result-wide / move-result-object
            0x0a..=0x0c => {
                let t = state.result.take().unwrap_or(Unknown);
                let t = match op {
                    0x0b => Scalar64,
                    0x0c => Ref,
                    _ => t,
                };
                self.set(state, pc, r(0), t)?;
            }
            0x0d => self.set(state, pc, r(0), Ref)?, // move-exception
            0x0e => self.check_no_uninit(state),
            0x0f => {
                self.use_reg(state, pc, r(0), UseCtx::Scalar32)?;
                self.check_no_uninit(state);
            }
            0x10 => {
                self.use_reg(state, pc, r(0), UseCtx::Scalar64)?;
                self.check_no_uninit(state);
            }
            0x11 => {
                self.use_reg(state, pc, r(0), UseCtx::Ref)?;
                self.check_no_uninit(state);
            }
            0x12 => {
                let imm = decode_imm(insns, insn);
                let t = if imm == 0 {
                    NullConst(pc as u32)
                } else {
                    Scalar32
                };
                self.set(state, pc, r(0), t)?;
            }
            0x13..=0x15 => self.set(state, pc, r(0), Scalar32)?,
            0x16..=0x19 => self.set(state, pc, r(0), Scalar64)?,
            0x1a..=0x1c => self.set(state, pc, r(0), Ref)?,
            0x1d | 0x1e => {
                self.use_reg(state, pc, r(0), UseCtx::Ref)?;
            }
            0x1f => {
                // check-cast: uninitialized String must not be cast
                // before <init> in this analysis (escape).
                self.use_reg(state, pc, r(0), UseCtx::Ref)?;
                self.set(state, pc, r(0), Ref)?;
            }
            0x20 => {
                self.use_reg(state, pc, r(1), UseCtx::Ref)?;
                self.set(state, pc, r(0), Scalar32)?;
            }
            0x21 => {
                self.use_reg(state, pc, r(1), UseCtx::Ref)?;
                self.set(state, pc, r(0), Scalar32)?;
            }
            0x22 => {
                let type_idx = self.index(pc)?[0].1;
                let desc = self
                    .symbols
                    .type_descriptor(type_idx)
                    .ok_or_else(|| malformed(pc, "type index out of range"))?;
                if desc == "Ljava/lang/String;" {
                    if let Some(rec) = &mut self.recorder {
                        rec.string_allocs.insert(pc as u32);
                        rec.has_string_uninit = true;
                    }
                    self.set(state, pc, r(0), UninitializedString(pc as u32))?;
                } else {
                    self.set(state, pc, r(0), Ref)?;
                }
            }
            0x23 => {
                self.use_reg(state, pc, r(1), UseCtx::Scalar32)?;
                self.set(state, pc, r(0), Ref)?;
            }
            0x24 | 0x25 => {
                for &arg in &regs {
                    self.use_reg(state, pc, arg, UseCtx::Any)?;
                }
                state.result = Some(Ref);
            }
            0x26 => {
                self.use_reg(state, pc, r(0), UseCtx::Ref)?;
            }
            0x27 => {
                self.use_reg(state, pc, r(0), UseCtx::Ref)?;
                self.check_no_uninit(state);
            }
            0x28..=0x2a => {}
            0x2b | 0x2c => {
                self.use_reg(state, pc, r(0), UseCtx::Scalar32)?;
            }
            0x2d..=0x31 => {
                let ctx = if op <= 0x2e {
                    UseCtx::Scalar32
                } else {
                    UseCtx::Scalar64
                };
                self.use_reg(state, pc, r(1), ctx)?;
                self.use_reg(state, pc, r(2), ctx)?;
                self.set(state, pc, r(0), Scalar32)?;
            }
            0x32..=0x37 => {
                // if-eq/if-ne accept references; ordered compares
                // are scalar-only.
                let ctx = if op <= 0x33 {
                    UseCtx::Any
                } else {
                    UseCtx::Scalar32
                };
                let a = self.use_reg(state, pc, r(0), ctx)?;
                let b = self.use_reg(state, pc, r(1), ctx)?;
                if op <= 0x33 && self.recorder.is_some() {
                    // NullConst compared against a reference (or
                    // another null) is a reference use; against a
                    // scalar it is a scalar use.
                    for (t, other) in [(a, b), (b, a)] {
                        if let (NullConst(def), Some(rec)) = (t, self.recorder.as_mut()) {
                            let entry = rec.null_uses.entry(def).or_default();
                            match other {
                                Ref | NullConst(_) | UninitializedString(_) => entry.1 = true,
                                Scalar32 => entry.0 = true,
                                _ => {}
                            }
                        }
                    }
                }
            }
            0x38..=0x3d => {
                // if-eqz/if-nez: NullConst operand is a reference
                // use (§5.2 lowers to IF_OBJZ); a Scalar32 operand
                // stays scalar. Recording happens via ctx choice.
                let t = self.reg(state, pc, r(0))?;
                let ctx = match t {
                    NullConst(_) | Ref | UninitializedString(_) if op <= 0x39 => UseCtx::Ref,
                    _ => UseCtx::Scalar32,
                };
                self.use_reg(state, pc, r(0), ctx)?;
            }
            0x44..=0x51 => {
                // aget*/aput*: value, array, index
                let kind = array_kind(op).reg_type();
                if op <= 0x4a {
                    self.use_reg(state, pc, r(1), UseCtx::Ref)?;
                    self.use_reg(state, pc, r(2), UseCtx::Scalar32)?;
                    self.set(state, pc, r(0), kind)?;
                } else {
                    self.use_reg(state, pc, r(0), ctx_of(kind))?;
                    self.use_reg(state, pc, r(1), UseCtx::Ref)?;
                    self.use_reg(state, pc, r(2), UseCtx::Scalar32)?;
                }
            }
            0x52..=0x6d => {
                // iget*/iput*/sget*/sput*
                let field_idx = self.index(pc)?[0].1;
                let desc = self
                    .symbols
                    .field_descriptor(field_idx)
                    .ok_or_else(|| malformed(pc, "field index out of range"))?;
                let kind = RegType::of_descriptor(&desc);
                let is_get = matches!(op, 0x52..=0x58 | 0x60..=0x66);
                let is_instance = op <= 0x5f;
                if is_get {
                    if is_instance {
                        self.use_reg(state, pc, r(1), UseCtx::Ref)?;
                    }
                    self.set(state, pc, r(0), kind)?;
                } else {
                    self.use_reg(state, pc, r(0), ctx_of(kind))?;
                    if is_instance {
                        self.use_reg(state, pc, r(1), UseCtx::Ref)?;
                    }
                }
            }
            0x6e..=0x72 | 0x74..=0x78 => {
                let sig = self.method_sig(pc)?;
                let is_static = matches!(op, 0x71 | 0x77);
                let is_direct = matches!(op, 0x70 | 0x76);
                let mut arg_regs = regs.iter().copied();
                if !is_static {
                    let recv = arg_regs.next().unwrap_or(0);
                    let t = self.reg(state, pc, recv)?;
                    let is_string_init = is_direct
                        && sig.name == "<init>"
                        && sig.class_descriptor == "Ljava/lang/String;";
                    match t {
                        UninitializedString(site) if is_string_init => {
                            if let Some(rec) = &mut self.recorder {
                                rec.string_paired.insert(site);
                                rec.has_string_uninit = true;
                            }
                            // The interpreter backfills every alias slot at
                            // INVOKE_DIRECT (§5.3); model that by
                            // initializing all slots holding this site.
                            for slot in &mut state.regs {
                                if *slot == UninitializedString(site) {
                                    *slot = Ref;
                                }
                            }
                        }
                        UninitializedString(_) => {
                            if self.recorder.is_some() {
                                self.flags.string_unpairable = true;
                            }
                        }
                        _ => {
                            self.use_reg(state, pc, recv, UseCtx::Ref)?;
                        }
                    }
                }
                // Argument registers follow wide-slot layout: a
                // J/D parameter consumes two argument slots in the
                // register list.
                let mut slot = 0usize;
                for param in &sig.params {
                    let arg = regs
                        .get(if is_static { slot } else { slot + 1 })
                        .copied()
                        .ok_or_else(|| malformed(pc, "invoke argument count mismatch"))?;
                    self.use_reg(state, pc, arg, ctx_of(RegType::of_descriptor(param)))?;
                    slot += if RegType::is_wide_descriptor(param) {
                        2
                    } else {
                        1
                    };
                }
                state.result = if sig.return_descriptor == "V" {
                    None
                } else {
                    Some(RegType::of_descriptor(&sig.return_descriptor))
                };
            }
            0x7b..=0x8f => {
                let (src_ctx, dst) = unary_kinds(op);
                self.use_reg(state, pc, r(1), src_ctx)?;
                self.set(state, pc, r(0), dst)?;
            }
            0x90..=0xaf => {
                let kind = binop_kind(op).reg_type();
                self.use_reg(state, pc, r(1), ctx_of(kind))?;
                self.use_reg(state, pc, r(2), ctx_of(kind))?;
                self.set(state, pc, r(0), kind)?;
            }
            0xb0..=0xcf => {
                let kind = binop_kind(op - 0x20).reg_type();
                self.use_reg(state, pc, r(0), ctx_of(kind))?;
                self.use_reg(state, pc, r(1), ctx_of(kind))?;
                self.set(state, pc, r(0), kind)?;
            }
            0xd0..=0xe2 => {
                self.use_reg(state, pc, r(1), UseCtx::Scalar32)?;
                self.set(state, pc, r(0), Scalar32)?;
            }
            _ => return Err(ExtractError::Skip(SkipReason::UnsupportedOpcode)),
        }
        Ok(())
    }

    fn check_no_uninit(&mut self, state: &State) {
        if self.recorder.is_some()
            && state
                .regs
                .iter()
                .any(|t| matches!(t, RegType::UninitializedString(_)))
        {
            self.flags.string_unpairable = true;
        }
    }
}

fn ctx_of(t: RegType) -> UseCtx {
    match t {
        RegType::Scalar64 => UseCtx::Scalar64,
        RegType::Ref => UseCtx::Ref,
        _ => UseCtx::Scalar32,
    }
}

fn array_kind(op: u8) -> ValueKind {
    // aget, aget-wide, aget-object, aget-boolean/byte/char/short,
    // then the same order for aput. The generic aget/aput covers
    // both int and float (aget-wide/aput-wide: long and double),
    // so Int/Long here only record the width class; the runtime
    // resolves the actual component type before the typed JNI
    // region call.
    match (op - 0x44) % 7 {
        1 => ValueKind::Long,
        2 => ValueKind::Obj,
        3 => ValueKind::Bool,
        4 => ValueKind::Byte,
        5 => ValueKind::Char,
        6 => ValueKind::Short,
        _ => ValueKind::Int,
    }
}

fn unary_kinds(op: u8) -> (UseCtx, RegType) {
    use RegType::*;
    match op {
        0x7b | 0x7c => (UseCtx::Scalar32, Scalar32), // neg/not-int
        0x7d | 0x7e => (UseCtx::Scalar64, Scalar64), // neg/not-long
        0x7f => (UseCtx::Scalar32, Scalar32),        // neg-float
        0x80 => (UseCtx::Scalar64, Scalar64),        // neg-double
        0x81 => (UseCtx::Scalar32, Scalar64),        // int-to-long
        0x82 => (UseCtx::Scalar32, Scalar32),        // int-to-float
        0x83 => (UseCtx::Scalar32, Scalar64),        // int-to-double
        0x84 => (UseCtx::Scalar64, Scalar32),        // long-to-int
        0x85 => (UseCtx::Scalar64, Scalar32),        // long-to-float
        0x86 => (UseCtx::Scalar64, Scalar64),        // long-to-double
        0x87 => (UseCtx::Scalar32, Scalar32),        // float-to-int
        0x88 => (UseCtx::Scalar32, Scalar64),        // float-to-long
        0x89 => (UseCtx::Scalar32, Scalar64),        // float-to-double
        0x8a => (UseCtx::Scalar64, Scalar32),        // double-to-int
        0x8b => (UseCtx::Scalar64, Scalar64),        // double-to-long
        0x8c => (UseCtx::Scalar64, Scalar32),        // double-to-float
        _ => (UseCtx::Scalar32, Scalar32),           // int-to-byte/char/short
    }
}

fn binop_kind(op: u8) -> BinKind {
    // 0x90..=0x9a int, 0x9b..=0xa5 long, 0xa6..=0xaa float,
    // 0xab..=0xaf double.
    match op {
        0x9b..=0xa5 => BinKind::I64,
        0xa6..=0xaa => BinKind::F32,
        0xab..=0xaf => BinKind::F64,
        _ => BinKind::I32,
    }
}

/// Run CFG construction plus forward type inference (§5.2).
pub fn analyze_types(
    code: &CodeItem,
    sig: &Signature,
    symbols: &dyn Symbols,
) -> Result<TypeAnalysis, ExtractError> {
    let cfg = build_cfg(code)?;
    let n_regs = code.registers_size as usize;
    let mut entry_regs = vec![RegType::Unknown; n_regs];
    // Parameter slots (§5.1): this, then params with wide = 2 slots,
    // ending at registers_size.
    let mut slots: Vec<RegType> = Vec::new();
    if !sig.is_static {
        slots.push(RegType::Ref);
    }
    for param in &sig.params {
        slots.push(RegType::of_descriptor(param));
        if RegType::is_wide_descriptor(param) {
            slots.push(RegType::Unknown);
        }
    }
    if slots.len() > code.ins_size as usize || code.ins_size as usize > n_regs {
        return Err(malformed(0, "parameter slots exceed ins_size"));
    }
    // Parameter area is the last ins_size registers (§5.1); the
    // interpreter places this+params at registers_size - ins_size,
    // so entry typing must use the same base even if a code item
    // declares trailing unused input slots.
    let start = n_regs - code.ins_size as usize;
    entry_regs[start..start + slots.len()].copy_from_slice(&slots);

    let mut infer = Infer {
        code,
        symbols,
        flags: AnalysisFlags::default(),
        recorder: None,
    };
    let unknown = State {
        regs: vec![RegType::Unknown; n_regs],
        result: None,
    };
    let mut entries: Vec<State> = vec![unknown; cfg.blocks.len()];
    if !entries.is_empty() {
        entries[0] = State {
            regs: entry_regs,
            result: None,
        };
    }
    let index_of: BTreeMap<usize, usize> = cfg
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_pc, i))
        .collect();
    // Worklist fixpoint; the lattice is finite and joins are
    // monotonic, so this terminates well before the guard.
    let mut work: Vec<usize> = (0..cfg.blocks.len()).collect();
    let mut guard = 0usize;
    while let Some(bi) = work.pop() {
        guard += 1;
        if guard > 100_000 {
            return Err(malformed(0, "type inference did not converge"));
        }
        if !cfg.blocks[bi].reachable {
            continue;
        }
        let exit = infer.transfer(&cfg.blocks[bi], &entries[bi].clone(), &cfg.instructions)?;
        for succ in &cfg.blocks[bi].successors {
            let Some(&ti) = index_of.get(&succ.target_pc) else {
                continue;
            };
            // Exception edges carry the join of entry and exit: the
            // throw may happen before or after this block's defs.
            let mut incoming = exit.clone();
            if succ.kind == EdgeKind::Exception {
                incoming.join(&entries[bi].clone(), &mut infer.flags);
            }
            if entries[ti].join(&incoming, &mut infer.flags) {
                work.push(ti);
            }
        }
    }
    // Recording pass over reachable blocks with converged entries.
    infer.recorder = Some(Recorder::default());
    for (bi, block) in cfg.blocks.iter().enumerate() {
        if block.reachable {
            infer.transfer(block, &entries[bi].clone(), &cfg.instructions)?;
        }
    }
    let recorder = infer.recorder.take().unwrap_or_default();
    let mut ambiguous_zero = infer.flags.ambiguous_zero;
    for (scalar, reference) in recorder.null_uses.values() {
        if *scalar && *reference {
            ambiguous_zero = true;
        }
    }
    let mut string_unpairable = infer.flags.string_unpairable;
    if recorder
        .string_allocs
        .iter()
        .any(|site| !recorder.string_paired.contains(site))
    {
        string_unpairable = true;
    }
    let null_ref_only = recorder
        .null_uses
        .iter()
        .filter(|(_, (scalar, reference))| !scalar && *reference)
        .map(|(def, _)| *def)
        .collect();
    Ok(TypeAnalysis {
        block_entry: entries.into_iter().map(|s| s.regs).collect(),
        cfg,
        ambiguous_zero,
        string_unpairable,
        has_string_uninit: recorder.has_string_uninit,
        null_ref_only,
    })
}

/// CFG-dependent eligibility checks (§4.3): the two skip reasons
/// that need type inference. `Ok(())` means neither applies.
pub fn check_cfg_eligibility(
    code: &CodeItem,
    sig: &Signature,
    symbols: &dyn Symbols,
) -> Result<(), SkipReason> {
    let analysis = analyze_types(code, sig, symbols).map_err(|_| SkipReason::UnsupportedOpcode)?;
    if analysis.string_unpairable {
        return Err(SkipReason::StringInitUnpairable);
    }
    if analysis.ambiguous_zero {
        return Err(SkipReason::AmbiguousZeroType);
    }
    Ok(())
}

/// Precise value kind, encoding per `protocol/shld_spec.toml`
/// `[value_kind]` (§5.4). Array opcodes do not distinguish
/// int/float or long/double element types; those lower to
/// `Int`/`Long` (same width and bit pattern, sign extension only
/// matters for the narrow kinds, which are exact).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Obj,
    Bool,
    Byte,
    Char,
    Short,
    Int,
    Long,
    Float,
    Double,
    Void,
}

impl ValueKind {
    pub fn code(self) -> u8 {
        use ValueKind::*;
        match self {
            Obj => 0,
            Bool => 1,
            Byte => 2,
            Char => 3,
            Short => 4,
            Int => 5,
            Long => 6,
            Float => 7,
            Double => 8,
            Void => 9,
        }
    }
    pub fn of_descriptor(desc: &str) -> ValueKind {
        match desc.as_bytes().first() {
            Some(b'Z') => ValueKind::Bool,
            Some(b'B') => ValueKind::Byte,
            Some(b'C') => ValueKind::Char,
            Some(b'S') => ValueKind::Short,
            Some(b'I') => ValueKind::Int,
            Some(b'J') => ValueKind::Long,
            Some(b'F') => ValueKind::Float,
            Some(b'D') => ValueKind::Double,
            Some(b'V') => ValueKind::Void,
            _ => ValueKind::Obj,
        }
    }
    pub fn is_wide(self) -> bool {
        matches!(self, ValueKind::Long | ValueKind::Double)
    }
    fn reg_type(self) -> RegType {
        match self {
            ValueKind::Obj => RegType::Ref,
            ValueKind::Long | ValueKind::Double => RegType::Scalar64,
            ValueKind::Void => RegType::Unknown,
            _ => RegType::Scalar32,
        }
    }
}

/// Precise binary-operation operand kind (§5.4 arithmetic
/// segments): distinguishes float/double from int/long, which
/// the coarse register lattice does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinKind {
    I32,
    I64,
    F32,
    F64,
}

impl BinKind {
    fn reg_type(self) -> RegType {
        match self {
            BinKind::I64 | BinKind::F64 => RegType::Scalar64,
            BinKind::I32 | BinKind::F32 => RegType::Scalar32,
        }
    }
}

/// Operand of a normalized binary operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Reg(u16),
    Imm(i32),
}

/// Normalized binary operator (kind carried separately).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Ushr,
}

/// Normalized unary operator / numeric conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    NegInt,
    NotInt,
    NegLong,
    NotLong,
    NegFloat,
    NegDouble,
    IntToLong,
    IntToFloat,
    IntToDouble,
    LongToInt,
    LongToFloat,
    LongToDouble,
    FloatToInt,
    FloatToLong,
    FloatToDouble,
    DoubleToInt,
    DoubleToLong,
    DoubleToFloat,
    IntToByte,
    IntToChar,
    IntToShort,
}

/// Comparison flavor for `cmpl/cmpg/cmp-long`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpKind {
    FloatLt,
    FloatGt,
    DoubleLt,
    DoubleGt,
    Long,
}

impl BinOp {
    /// `bin_op` sub-code from `protocol/shld_spec.toml`.
    pub fn sub_code(self) -> u8 {
        use BinOp::*;
        match self {
            Add => 0,
            Sub => 1,
            Mul => 2,
            Div => 3,
            Rem => 4,
            And => 5,
            Or => 6,
            Xor => 7,
            Shl => 8,
            Shr => 9,
            Ushr => 10,
        }
    }
}

impl UnaryOp {
    /// (`unary_op`/`cast_op` sub-code, is_cast) per spec tables.
    pub fn sub_code(self) -> (u8, bool) {
        use UnaryOp::*;
        match self {
            NegInt => (0, false),
            NotInt => (1, false),
            NegLong => (2, false),
            NotLong => (3, false),
            NegFloat => (4, false),
            NegDouble => (5, false),
            IntToLong => (0, true),
            IntToFloat => (1, true),
            IntToDouble => (2, true),
            LongToInt => (3, true),
            LongToFloat => (4, true),
            LongToDouble => (5, true),
            FloatToInt => (6, true),
            FloatToLong => (7, true),
            FloatToDouble => (8, true),
            DoubleToInt => (9, true),
            DoubleToLong => (10, true),
            DoubleToFloat => (11, true),
            IntToByte => (12, true),
            IntToChar => (13, true),
            IntToShort => (14, true),
        }
    }
}

impl CmpKind {
    /// `cmp_kind` sub-code from `protocol/shld_spec.toml`.
    pub fn sub_code(self) -> u8 {
        use CmpKind::*;
        match self {
            FloatLt => 0,
            FloatGt => 1,
            DoubleLt => 2,
            DoubleGt => 3,
            Long => 4,
        }
    }
}

/// Invoke dispatch kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvokeKind {
    Virtual,
    Super,
    Direct,
    Static,
    Interface,
}

/// One canonical VMP IR operation (§5.3, §5.4). Branch and switch
/// targets and try ranges are still in original Dalvik code-unit
/// pcs; `orig_pc -> vmp_pc` conversion happens at emission time
/// when instruction byte lengths are known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrOp {
    Nop,
    Move {
        kind: RegType,
        dst: u16,
        src: u16,
    },
    Const32 {
        dst: u16,
        value: i32,
    },
    Const64 {
        dst: u16,
        value: i64,
    },
    ConstNull {
        dst: u16,
    },
    ConstString {
        dst: u16,
        string_idx: u32,
    },
    ConstClass {
        dst: u16,
        type_idx: u32,
    },
    ReturnVoid,
    Return {
        kind: RegType,
        src: u16,
    },
    Goto {
        target_pc: usize,
    },
    /// `cond` uses the `branch_condition` encoding of
    /// `protocol/shld_spec.toml` (EQ=0, NE=1, LT=2, GE=3, LE=4,
    /// GT=5). `obj` selects `IF_OBJ`/`IF_OBJZ` over
    /// `IF_I32`/`IF_I32Z` (§5.2); `zero` is the one-operand form.
    If {
        obj: bool,
        zero: bool,
        cond: u8,
        lhs: u16,
        rhs: Option<u16>,
        target_pc: usize,
    },
    Switch {
        src: u16,
        /// `(key, target_pc)` sorted ascending by key (§5.3).
        cases: Vec<(i32, usize)>,
        default_pc: usize,
    },
    Throw {
        src: u16,
    },
    MoveException {
        dst: u16,
    },
    Cmp {
        kind: CmpKind,
        dst: u16,
        lhs: u16,
        rhs: u16,
    },
    BinOp {
        kind: BinKind,
        op: BinOp,
        dst: u16,
        lhs: Operand,
        rhs: Operand,
    },
    Unary {
        op: UnaryOp,
        dst: u16,
        src: u16,
    },
    NewInstance {
        dst: u16,
        type_idx: u32,
    },
    /// Peephole-fused `new-instance` + adjacent `invoke-direct
    /// <init>` (§5.3); `args` includes the receiver first.
    NewObject {
        dst: u16,
        type_idx: u32,
        method_idx: u32,
        args: Vec<u16>,
    },
    CheckCast {
        reg: u16,
        type_idx: u32,
    },
    InstanceOf {
        dst: u16,
        src: u16,
        type_idx: u32,
    },
    NewArray {
        dst: u16,
        size: u16,
        type_idx: u32,
    },
    ArrayLength {
        dst: u16,
        src: u16,
    },
    ArrayGet {
        kind: ValueKind,
        dst: u16,
        array: u16,
        index: u16,
    },
    ArrayPut {
        kind: ValueKind,
        value: u16,
        array: u16,
        index: u16,
    },
    FillArray {
        array: u16,
        width: u16,
        data: Vec<u8>,
    },
    FilledNewArray {
        type_idx: u32,
        args: Vec<u16>,
    },
    FieldGet {
        kind: ValueKind,
        field_idx: u32,
        obj: Option<u16>,
        dst: u16,
    },
    FieldPut {
        kind: ValueKind,
        field_idx: u32,
        obj: Option<u16>,
        value: u16,
    },
    Invoke {
        kind: InvokeKind,
        method_idx: u32,
        args: Vec<u16>,
    },
    MoveResult {
        kind: RegType,
        dst: u16,
    },
    Monitor {
        enter: bool,
        reg: u16,
    },
}

impl IrOp {
    /// Canonical opcode from `protocol/shld_spec.toml` (Canonical
    /// ISA v1, §5.4). Every IR op has an assigned number; the
    /// `Option` is retained for forward compatibility.
    pub fn canonical_opcode(&self) -> Option<u8> {
        use RegType::*;
        Some(match self {
            IrOp::Nop => 0x00,
            IrOp::Move { kind: Scalar64, .. } => 0x02,
            IrOp::Move { kind: Ref, .. } => 0x03,
            IrOp::Move { .. } => 0x01,
            IrOp::Const32 { .. } => 0x04,
            IrOp::Const64 { .. } => 0x05,
            IrOp::ConstNull { .. } => 0x06,
            IrOp::ConstString { .. } => 0x07,
            IrOp::ConstClass { .. } => 0x08,
            IrOp::ReturnVoid => 0x10,
            IrOp::Return { kind: Scalar64, .. } => 0x12,
            IrOp::Return { kind: Ref, .. } => 0x13,
            IrOp::Return { .. } => 0x11,
            IrOp::Goto { .. } => 0x14,
            IrOp::If {
                obj: false,
                zero: false,
                ..
            } => 0x15,
            IrOp::If {
                obj: false,
                zero: true,
                ..
            } => 0x16,
            IrOp::If {
                obj: true,
                zero: false,
                ..
            } => 0x17,
            IrOp::If {
                obj: true,
                zero: true,
                ..
            } => 0x18,
            IrOp::Switch { .. } => 0x19,
            IrOp::Throw { .. } => 0x1a,
            IrOp::MoveException { .. } => 0x1b,
            IrOp::BinOp {
                kind, op, lhs, rhs, ..
            } => {
                if matches!(lhs, Operand::Imm(_)) || matches!(rhs, Operand::Imm(_)) {
                    0x43 // BIN_I32_IMM
                } else {
                    let base = match kind {
                        BinKind::I32 => 0x20,
                        BinKind::I64 => 0x2b,
                        BinKind::F32 => 0x36,
                        BinKind::F64 => 0x3b,
                    };
                    base + op.sub_code()
                }
            }
            IrOp::Cmp { .. } => 0x40,
            IrOp::Unary { op, .. } => {
                if op.sub_code().1 {
                    0x42
                } else {
                    0x41
                }
            }
            IrOp::NewInstance { .. } => 0x50,
            IrOp::NewObject { .. } => 0x51,
            IrOp::CheckCast { .. } => 0x52,
            IrOp::InstanceOf { .. } => 0x53,
            IrOp::NewArray { .. } => 0x54,
            IrOp::ArrayLength { .. } => 0x55,
            IrOp::ArrayGet { .. } => 0x56,
            IrOp::ArrayPut { .. } => 0x57,
            IrOp::FillArray { .. } => 0x58,
            IrOp::FilledNewArray { .. } => 0x59,
            IrOp::FieldGet { obj: Some(_), .. } => 0x60,
            IrOp::FieldPut { obj: Some(_), .. } => 0x61,
            IrOp::FieldGet { obj: None, .. } => 0x62,
            IrOp::FieldPut { obj: None, .. } => 0x63,
            IrOp::Invoke { kind, .. } => match kind {
                InvokeKind::Virtual => 0x64,
                InvokeKind::Direct => 0x65,
                InvokeKind::Static => 0x66,
                InvokeKind::Interface => 0x67,
                InvokeKind::Super => 0x68,
            },
            IrOp::MoveResult { kind: Scalar64, .. } => 0x6a,
            IrOp::MoveResult { kind: Ref, .. } => 0x6b,
            IrOp::MoveResult { .. } => 0x69,
            IrOp::Monitor { enter: true, .. } => 0x70,
            IrOp::Monitor { enter: false, .. } => 0x71,
        })
    }
}

/// One IR instruction with its original Dalvik pc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrInstr {
    pub orig_pc: usize,
    pub op: IrOp,
}

/// One try range mapped to handler entry (§5.3), in original pcs.
/// `catch_type_idx` is `None` for catch-all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrTry {
    pub start_pc: usize,
    pub end_pc: usize,
    pub handler_pc: usize,
    pub catch_type_idx: Option<u32>,
}

/// A method lowered to canonical VMP IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedMethod {
    pub registers_size: u16,
    pub ins_size: u16,
    /// Method signature facts for `MethodMeta` emission (§7.3).
    pub is_static: bool,
    pub is_synchronized: bool,
    pub declaring_class_descriptor: Option<String>,
    pub param_descriptors: Vec<String>,
    pub return_descriptor: String,
    pub instrs: Vec<IrInstr>,
    pub tries: Vec<IrTry>,
    /// A non-fused uninitialized-String flow remains
    /// (`MethodMeta.flags` bit1, §7.3).
    pub has_string_uninit: bool,
}

const COND_MAP: [u8; 6] = [0, 1, 2, 3, 5, 4]; // eq,ne,lt,ge,gt,le

fn binop_of(op: u8) -> BinOp {
    // Within each kind group: add,sub,mul,div,rem,and,or,xor,shl,
    // shr,ushr for int/long; add,sub,mul,div,rem for float/double.
    let idx = match op {
        0x90..=0x9a => op - 0x90,
        0x9b..=0xa5 => op - 0x9b,
        0xa6..=0xaa => op - 0xa6,
        _ => op - 0xab,
    };
    match idx {
        0 => BinOp::Add,
        1 => BinOp::Sub,
        2 => BinOp::Mul,
        3 => BinOp::Div,
        4 => BinOp::Rem,
        5 => BinOp::And,
        6 => BinOp::Or,
        7 => BinOp::Xor,
        8 => BinOp::Shl,
        9 => BinOp::Shr,
        _ => BinOp::Ushr,
    }
}

fn unary_of(op: u8) -> UnaryOp {
    use UnaryOp::*;
    match op {
        0x7b => NegInt,
        0x7c => NotInt,
        0x7d => NegLong,
        0x7e => NotLong,
        0x7f => NegFloat,
        0x80 => NegDouble,
        0x81 => IntToLong,
        0x82 => IntToFloat,
        0x83 => IntToDouble,
        0x84 => LongToInt,
        0x85 => LongToFloat,
        0x86 => LongToDouble,
        0x87 => FloatToInt,
        0x88 => FloatToLong,
        0x89 => FloatToDouble,
        0x8a => DoubleToInt,
        0x8b => DoubleToLong,
        0x8c => DoubleToFloat,
        0x8d => IntToByte,
        0x8e => IntToChar,
        _ => IntToShort,
    }
}

/// Lower one method to canonical VMP IR (§5.3). Runs type inference
/// first; the two CFG-dependent skip reasons surface as
/// [`ExtractError::Skip`], as does any unsupported opcode.
pub fn lower_method(
    code: &CodeItem,
    sig: &Signature,
    symbols: &dyn Symbols,
) -> Result<ExtractedMethod, ExtractError> {
    let analysis = analyze_types(code, sig, symbols)?;
    if analysis.string_unpairable {
        return Err(ExtractError::Skip(SkipReason::StringInitUnpairable));
    }
    if analysis.ambiguous_zero {
        return Err(ExtractError::Skip(SkipReason::AmbiguousZeroType));
    }
    let insns = &code.insns;
    let mut infer = Infer {
        code,
        symbols,
        flags: AnalysisFlags::default(),
        recorder: None,
    };
    let mut out: Vec<IrInstr> = Vec::new();
    let mut has_string_uninit = false;
    for (bi, block) in analysis.cfg.blocks.iter().enumerate() {
        let mut state = State {
            regs: analysis.block_entry[bi].clone(),
            result: None,
        };
        let block_insns: Vec<&Instruction> = analysis
            .cfg
            .instructions
            .iter()
            .filter(|i| i.pc >= block.start_pc && i.pc < block.end_pc && i.payload.is_none())
            .collect();
        let mut i = 0;
        while i < block_insns.len() {
            let insn = block_insns[i];
            // Peephole fusion: new-instance immediately followed by
            // invoke-direct <init> on the same register (§5.3).
            if insn.opcode == 0x22 {
                if let Some(next) = block_insns.get(i + 1) {
                    if matches!(next.opcode, 0x70 | 0x76) {
                        let dst = decode_regs(insns, insn)[0];
                        let args = decode_regs(insns, next);
                        if args.first() == Some(&dst) {
                            let method_idx = opcode::index_operands(insns, next.pc)?[0].1;
                            if let Some(msig) = symbols.method(method_idx) {
                                if msig.name == "<init>" {
                                    let type_idx = opcode::index_operands(insns, insn.pc)?[0].1;
                                    out.push(IrInstr {
                                        orig_pc: insn.pc,
                                        op: IrOp::NewObject {
                                            dst,
                                            type_idx,
                                            method_idx,
                                            args,
                                        },
                                    });
                                    infer.step(&mut state, insn)?;
                                    infer.step(&mut state, next)?;
                                    i += 2;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            let op = lower_one(code, symbols, &analysis, &state, insn)?;
            if let IrOp::NewInstance { type_idx, .. } = &op {
                if symbols.type_descriptor(*type_idx).as_deref() == Some("Ljava/lang/String;") {
                    has_string_uninit = true;
                }
            }
            out.push(IrInstr {
                orig_pc: insn.pc,
                op,
            });
            infer.step(&mut state, insn)?;
            i += 1;
        }
    }
    // Payloads are inlined into Switch/FillArray; unreachable
    // payload-only regions produce no IR.
    let mut tries = Vec::new();
    for try_item in &code.tries {
        if try_item.insn_count == 0 {
            continue;
        }
        let handler = code
            .handlers
            .iter()
            .find(|h| h.offset == try_item.handler_off as u32)
            .ok_or_else(|| malformed(try_item.start_addr as usize, "try handler not found"))?;
        let start_pc = try_item.start_addr as usize;
        let end_pc = start_pc + try_item.insn_count as usize;
        for &(type_idx, addr) in &handler.pairs {
            tries.push(IrTry {
                start_pc,
                end_pc,
                handler_pc: addr as usize,
                catch_type_idx: Some(type_idx),
            });
        }
        if let Some(addr) = handler.catch_all_addr {
            tries.push(IrTry {
                start_pc,
                end_pc,
                handler_pc: addr as usize,
                catch_type_idx: None,
            });
        }
    }
    let mut method = ExtractedMethod {
        registers_size: code.registers_size,
        ins_size: code.ins_size,
        is_static: sig.is_static,
        is_synchronized: sig.is_synchronized,
        declaring_class_descriptor: sig.this_descriptor.clone(),
        param_descriptors: sig.params.clone(),
        return_descriptor: sig.return_descriptor.clone(),
        instrs: out,
        tries,
        has_string_uninit,
    };
    let reachable = validate_ir(&method, symbols)?;
    trim_trailing_unreachable_nops(&mut method, &reachable);
    Ok(method)
}

/// Strip unreachable trailing `IrOp::Nop` instructions (such as
/// DEX 2-byte alignment padding before switch/fill-array payloads)
/// that are not referenced by any branch or try entry.
fn trim_trailing_unreachable_nops(method: &mut ExtractedMethod, reachable: &[bool]) {
    if method.instrs.len() <= 1 {
        return;
    }
    let mut referenced_pcs: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for instr in &method.instrs {
        match &instr.op {
            IrOp::Goto { target_pc } | IrOp::If { target_pc, .. } => {
                referenced_pcs.insert(*target_pc);
            }
            IrOp::Switch {
                cases, default_pc, ..
            } => {
                referenced_pcs.insert(*default_pc);
                for &(_, target_pc) in cases {
                    referenced_pcs.insert(target_pc);
                }
            }
            _ => {}
        }
    }
    for t in &method.tries {
        referenced_pcs.insert(t.start_pc);
        referenced_pcs.insert(t.handler_pc);
    }
    while method.instrs.len() > 1 {
        let last_idx = method.instrs.len() - 1;
        let last = &method.instrs[last_idx];
        if !matches!(last.op, IrOp::Nop)
            || reachable[last_idx]
            || referenced_pcs.contains(&last.orig_pc)
        {
            break;
        }
        method.instrs.pop();
    }
}

/// Pre-emission wire validation (§5.5): every invariant the C++
/// interpreter faults on at runtime — register operands inside
/// the frame, branch/switch/try targets on instruction
/// boundaries, invoke argument-slot counts matching the callee
/// signature (wide parameters take two slots), condition codes
/// in range — is checked here over the lowered IR. A failure
/// skips the method instead of shipping bytecode that crashes
/// on device. This is the host half of the emit/interpreter
/// contract; `docs/shield-dex.md` §5.5 is the checklist.
fn validate_ir(method: &ExtractedMethod, symbols: &dyn Symbols) -> Result<Vec<bool>, ExtractError> {
    let fail = || ExtractError::Skip(SkipReason::ValidationFailed);
    if method.registers_size == 0
        || method.registers_size > crate::rules::MAX_REGISTERS
        || method.ins_size > method.registers_size
        || method.instrs.is_empty()
    {
        return Err(fail());
    }
    let param_slots: usize = method
        .param_descriptors
        .iter()
        .map(|p| if RegType::is_wide_descriptor(p) { 2 } else { 1 })
        .sum();
    if param_slots + usize::from(!method.is_static) > method.ins_size as usize {
        return Err(fail());
    }
    let boundaries: std::collections::BTreeSet<usize> =
        method.instrs.iter().map(|i| i.orig_pc).collect();
    if boundaries.len() != method.instrs.len() {
        return Err(fail());
    }
    let reg_ok = |r: u16| r < method.registers_size;
    let slots_of = |params: &[String]| -> usize {
        params
            .iter()
            .map(|p| if RegType::is_wide_descriptor(p) { 2 } else { 1 })
            .sum()
    };
    for instr in &method.instrs {
        let mut regs: Vec<u16> = Vec::new();
        match &instr.op {
            IrOp::Nop | IrOp::ReturnVoid => {}
            IrOp::Move { dst, src, .. } => regs.extend([*dst, *src]),
            IrOp::Const32 { dst, .. }
            | IrOp::Const64 { dst, .. }
            | IrOp::ConstNull { dst }
            | IrOp::ConstString { dst, .. }
            | IrOp::ConstClass { dst, .. }
            | IrOp::NewInstance { dst, .. }
            | IrOp::MoveException { dst }
            | IrOp::MoveResult { dst, .. } => regs.push(*dst),
            IrOp::Return { src, .. } | IrOp::Throw { src } => regs.push(*src),
            IrOp::Monitor { reg, .. } => regs.push(*reg),
            IrOp::Goto { target_pc } => {
                if !boundaries.contains(target_pc) {
                    return Err(fail());
                }
            }
            IrOp::If {
                cond,
                lhs,
                rhs,
                target_pc,
                zero,
                ..
            } => {
                if *cond > 5 || !boundaries.contains(target_pc) || (*zero && rhs.is_some()) {
                    return Err(fail());
                }
                regs.push(*lhs);
                if let Some(rhs) = rhs {
                    regs.push(*rhs);
                }
            }
            IrOp::Switch {
                src,
                cases,
                default_pc,
            } => {
                if !boundaries.contains(default_pc)
                    || cases.iter().any(|(_, t)| !boundaries.contains(t))
                    || !cases.windows(2).all(|w| w[0].0 < w[1].0)
                {
                    return Err(fail());
                }
                regs.push(*src);
            }
            IrOp::Cmp { dst, lhs, rhs, .. } => regs.extend([*dst, *lhs, *rhs]),
            IrOp::BinOp { dst, lhs, rhs, .. } => {
                regs.push(*dst);
                for operand in [lhs, rhs] {
                    if let Operand::Reg(r) = operand {
                        regs.push(*r);
                    }
                }
            }
            IrOp::Unary { dst, src, .. } => regs.extend([*dst, *src]),
            IrOp::NewObject {
                dst,
                method_idx,
                args,
                ..
            } => {
                let sig = symbols.method(*method_idx).ok_or_else(fail)?;
                if sig.name != "<init>"
                    || args.first() != Some(dst)
                    || args.len() != 1 + slots_of(&sig.params)
                {
                    return Err(fail());
                }
                regs.push(*dst);
                regs.extend(args.iter().copied());
            }
            IrOp::CheckCast { reg, .. } => regs.push(*reg),
            IrOp::InstanceOf { dst, src, .. } => regs.extend([*dst, *src]),
            IrOp::NewArray { dst, size, .. } => regs.extend([*dst, *size]),
            IrOp::ArrayLength { dst, src } => regs.extend([*dst, *src]),
            IrOp::ArrayGet {
                dst, array, index, ..
            } => regs.extend([*dst, *array, *index]),
            IrOp::ArrayPut {
                value,
                array,
                index,
                ..
            } => regs.extend([*value, *array, *index]),
            IrOp::FillArray { array, width, data } => {
                if !matches!(width, 1 | 2 | 4 | 8) || data.len() % (*width as usize) != 0 {
                    return Err(fail());
                }
                regs.push(*array);
            }
            IrOp::FilledNewArray { args, .. } => {
                if args.len() > u8::MAX as usize {
                    return Err(fail());
                }
                regs.extend(args.iter().copied());
            }
            IrOp::FieldGet { obj, dst, .. } => {
                regs.push(*dst);
                if let Some(obj) = obj {
                    regs.push(*obj);
                }
            }
            IrOp::FieldPut { obj, value, .. } => {
                regs.push(*value);
                if let Some(obj) = obj {
                    regs.push(*obj);
                }
            }
            IrOp::Invoke {
                kind,
                method_idx,
                args,
            } => {
                let sig = symbols.method(*method_idx).ok_or_else(fail)?;
                let receiver = usize::from(*kind != InvokeKind::Static);
                if args.len() != receiver + slots_of(&sig.params) || args.len() > u8::MAX as usize {
                    return Err(fail());
                }
                regs.extend(args.iter().copied());
            }
        }
        if regs.iter().any(|&r| !reg_ok(r)) {
            return Err(fail());
        }
    }
    for t in &method.tries {
        if !boundaries.contains(&t.start_pc)
            || !boundaries.contains(&t.handler_pc)
            || t.end_pc <= t.start_pc
        {
            return Err(fail());
        }
    }
    // Control-flow reachability: walk successors from the entry
    // (fallthrough, branch/switch targets, and try handlers
    // whose protected range contains a reachable instruction).
    // A reachable instruction that falls through past the last
    // instruction would fault kMissingReturn on device, so the
    // method is skipped instead. Unreachable blocks are legal
    // (compilers emit them) and are not rejected; back edges
    // need no special case beyond target-boundary checks above.
    let reachable = {
        let index_of: std::collections::HashMap<usize, usize> = method
            .instrs
            .iter()
            .enumerate()
            .map(|(i, instr)| (instr.orig_pc, i))
            .collect();
        let mut reachable = vec![false; method.instrs.len()];
        let mut work = vec![0usize];
        while let Some(i) = work.pop() {
            if reachable[i] {
                continue;
            }
            reachable[i] = true;
            let instr = &method.instrs[i];
            let mut succ: Vec<usize> = Vec::new();
            let falls_through = !matches!(
                instr.op,
                IrOp::ReturnVoid | IrOp::Return { .. } | IrOp::Throw { .. } | IrOp::Goto { .. }
            );
            if falls_through {
                if i + 1 >= method.instrs.len() {
                    return Err(fail());
                }
                succ.push(i + 1);
            }
            match &instr.op {
                IrOp::Goto { target_pc } | IrOp::If { target_pc, .. } => {
                    succ.push(index_of[target_pc]);
                }
                IrOp::Switch {
                    cases, default_pc, ..
                } => {
                    succ.push(index_of[default_pc]);
                    succ.extend(cases.iter().map(|(_, t)| index_of[t]));
                }
                _ => {}
            }
            for t in &method.tries {
                if t.start_pc <= instr.orig_pc && instr.orig_pc < t.end_pc {
                    succ.push(index_of[&t.handler_pc]);
                }
            }
            work.extend(succ);
        }
        reachable
    };
    Ok(reachable)
}

fn lower_one(
    code: &CodeItem,
    symbols: &dyn Symbols,
    analysis: &TypeAnalysis,
    state: &State,
    insn: &Instruction,
) -> Result<IrOp, ExtractError> {
    use RegType::*;
    let insns = &code.insns;
    let pc = insn.pc;
    let op = insn.opcode;
    match opcode::opcode_info(op) {
        Some(info) if info.is_supported() => {}
        _ => return Err(ExtractError::Skip(SkipReason::UnsupportedOpcode)),
    }
    let regs = decode_regs(insns, insn);
    let r = |i: usize| regs.get(i).copied().unwrap_or(0);
    let index = |code: &CodeItem| -> Result<u32, ExtractError> {
        Ok(opcode::index_operands(&code.insns, pc)?[0].1)
    };
    let reg_type = |reg: u16| state.regs.get(reg as usize).copied().unwrap_or(Unknown);
    let is_ref_like = |t: RegType| matches!(t, Ref | NullConst(_) | UninitializedString(_));
    Ok(match op {
        0x00 => IrOp::Nop,
        0x01..=0x09 => IrOp::Move {
            kind: match op {
                0x04..=0x06 => Scalar64,
                0x07..=0x09 => Ref,
                _ => Scalar32,
            },
            dst: r(0),
            src: r(1),
        },
        0x0a..=0x0c => IrOp::MoveResult {
            kind: match op {
                0x0b => Scalar64,
                0x0c => Ref,
                _ => Scalar32,
            },
            dst: r(0),
        },
        0x0d => IrOp::MoveException { dst: r(0) },
        0x0e => IrOp::ReturnVoid,
        0x0f..=0x11 => IrOp::Return {
            kind: match op {
                0x10 => Scalar64,
                0x11 => Ref,
                _ => Scalar32,
            },
            src: r(0),
        },
        0x12 => {
            let imm = decode_imm(insns, insn);
            if imm == 0 && analysis.null_ref_only.contains(&(pc as u32)) {
                IrOp::ConstNull { dst: r(0) }
            } else {
                IrOp::Const32 {
                    dst: r(0),
                    value: imm,
                }
            }
        }
        0x13 => IrOp::Const32 {
            dst: r(0),
            value: decode_imm(insns, insn),
        },
        0x14 => IrOp::Const32 {
            dst: r(0),
            value: decode_u32(insns, pc) as i32,
        },
        0x15 => IrOp::Const32 {
            dst: r(0),
            value: decode_imm(insns, insn) << 16,
        },
        0x16 => IrOp::Const64 {
            dst: r(0),
            value: decode_imm(insns, insn) as i64,
        },
        0x17 => IrOp::Const64 {
            dst: r(0),
            value: decode_u32(insns, pc) as i32 as i64,
        },
        0x18 => {
            let mut value = 0i64;
            for i in 0..4 {
                value |= (insns[pc + 1 + i] as i64) << (16 * i);
            }
            IrOp::Const64 { dst: r(0), value }
        }
        0x19 => IrOp::Const64 {
            dst: r(0),
            value: (decode_imm(insns, insn) as i64) << 48,
        },
        0x1a | 0x1b => IrOp::ConstString {
            dst: r(0),
            string_idx: index(code)?,
        },
        0x1c => IrOp::ConstClass {
            dst: r(0),
            type_idx: index(code)?,
        },
        0x1d | 0x1e => IrOp::Monitor {
            enter: op == 0x1d,
            reg: r(0),
        },
        0x1f => IrOp::CheckCast {
            reg: r(0),
            type_idx: index(code)?,
        },
        0x20 => IrOp::InstanceOf {
            dst: r(0),
            src: r(1),
            type_idx: index(code)?,
        },
        0x21 => IrOp::ArrayLength {
            dst: r(0),
            src: r(1),
        },
        0x22 => IrOp::NewInstance {
            dst: r(0),
            type_idx: index(code)?,
        },
        0x23 => IrOp::NewArray {
            dst: r(0),
            size: r(1),
            type_idx: index(code)?,
        },
        0x24 | 0x25 => {
            // The Dalvik argument count is in words: a wide (J/D)
            // element occupies two register slots, but the IR (and
            // the interpreter) list one register per element.
            let type_idx = index(code)?;
            let desc = symbols
                .type_descriptor(type_idx)
                .ok_or_else(|| malformed(pc, "type index out of range"))?;
            let wide = matches!(desc.as_bytes().get(1), Some(b'J' | b'D'));
            let args = if wide {
                regs.iter().step_by(2).copied().collect()
            } else {
                regs.clone()
            };
            IrOp::FilledNewArray { type_idx, args }
        }
        0x26 => {
            let payload_pc = pc as i64 + decode_u32(insns, pc) as i32 as i64;
            let payload_pc = check_payload(insns, pc, payload_pc, PayloadKind::FillArrayData)?;
            if payload_pc + 4 > insns.len() {
                return Err(malformed(pc, "fill-array-data payload truncated"));
            }
            let width = insns[payload_pc + 1];
            let size = decode_u32(insns, payload_pc + 1) as usize;
            let byte_len = size
                .checked_mul(width as usize)
                .ok_or_else(|| malformed(pc, "fill-array-data size overflow"))?;
            let data_units = byte_len.div_ceil(2);
            let end = payload_pc
                .checked_add(4)
                .and_then(|n| n.checked_add(data_units));
            if !matches!(end, Some(e) if e <= insns.len()) {
                return Err(malformed(pc, "fill-array-data payload truncated"));
            }
            let mut data = Vec::with_capacity(byte_len);
            for i in 0..byte_len {
                let unit = insns[payload_pc + 4 + i / 2];
                data.push(if i % 2 == 0 {
                    (unit & 0xff) as u8
                } else {
                    (unit >> 8) as u8
                });
            }
            IrOp::FillArray {
                array: r(0),
                width,
                data,
            }
        }
        0x27 => IrOp::Throw { src: r(0) },
        0x28..=0x2a => IrOp::Goto {
            target_pc: branch_target(insns, insn).unwrap_or(0) as usize,
        },
        0x2b | 0x2c => {
            let mut cases = switch_cases(insns, insn)?;
            cases.sort_by_key(|(key, _)| *key);
            IrOp::Switch {
                src: r(0),
                cases,
                default_pc: pc + insn.len,
            }
        }
        0x2d..=0x31 => IrOp::Cmp {
            kind: match op {
                0x2d => CmpKind::FloatLt,
                0x2e => CmpKind::FloatGt,
                0x2f => CmpKind::DoubleLt,
                0x30 => CmpKind::DoubleGt,
                _ => CmpKind::Long,
            },
            dst: r(0),
            lhs: r(1),
            rhs: r(2),
        },
        0x32..=0x37 => IrOp::If {
            obj: op <= 0x33 && (is_ref_like(reg_type(r(0))) || is_ref_like(reg_type(r(1)))),
            zero: false,
            cond: COND_MAP[(op - 0x32) as usize],
            lhs: r(0),
            rhs: Some(r(1)),
            target_pc: branch_target(insns, insn).unwrap_or(0) as usize,
        },
        0x38..=0x3d => IrOp::If {
            obj: op <= 0x39 && is_ref_like(reg_type(r(0))),
            zero: true,
            cond: COND_MAP[(op - 0x38) as usize],
            lhs: r(0),
            rhs: None,
            target_pc: branch_target(insns, insn).unwrap_or(0) as usize,
        },
        0x44..=0x4a => IrOp::ArrayGet {
            kind: array_kind(op),
            dst: r(0),
            array: r(1),
            index: r(2),
        },
        0x4b..=0x51 => IrOp::ArrayPut {
            kind: array_kind(op),
            value: r(0),
            array: r(1),
            index: r(2),
        },
        0x52..=0x6d => {
            let field_idx = index(code)?;
            let desc = symbols
                .field_descriptor(field_idx)
                .ok_or_else(|| malformed(pc, "field index out of range"))?;
            let kind = ValueKind::of_descriptor(&desc);
            let is_get = matches!(op, 0x52..=0x58 | 0x60..=0x66);
            let obj = if op <= 0x5f { Some(r(1)) } else { None };
            if is_get {
                IrOp::FieldGet {
                    kind,
                    field_idx,
                    obj,
                    dst: r(0),
                }
            } else {
                IrOp::FieldPut {
                    kind,
                    field_idx,
                    obj,
                    value: r(0),
                }
            }
        }
        0x6e..=0x72 | 0x74..=0x78 => IrOp::Invoke {
            kind: match op {
                0x6e | 0x74 => InvokeKind::Virtual,
                0x6f | 0x75 => InvokeKind::Super,
                0x70 | 0x76 => InvokeKind::Direct,
                0x71 | 0x77 => InvokeKind::Static,
                _ => InvokeKind::Interface,
            },
            method_idx: index(code)?,
            args: regs.clone(),
        },
        0x7b..=0x8f => IrOp::Unary {
            op: unary_of(op),
            dst: r(0),
            src: r(1),
        },
        0x90..=0xaf => IrOp::BinOp {
            kind: binop_kind(op),
            op: binop_of(op),
            dst: r(0),
            lhs: Operand::Reg(r(1)),
            rhs: Operand::Reg(r(2)),
        },
        0xb0..=0xcf => IrOp::BinOp {
            kind: binop_kind(op - 0x20),
            op: binop_of(op - 0x20),
            dst: r(0),
            lhs: Operand::Reg(r(0)),
            rhs: Operand::Reg(r(1)),
        },
        0xd0..=0xe2 => {
            // lit16/lit8 int ops; rsub (0xd1/0xd9) is imm - reg.
            let imm = decode_imm(insns, insn);
            let (binop, lhs, rhs) = match op {
                0xd0 | 0xd8 => (BinOp::Add, Operand::Reg(r(1)), Operand::Imm(imm)),
                0xd1 | 0xd9 => (BinOp::Sub, Operand::Imm(imm), Operand::Reg(r(1))),
                0xd2 | 0xda => (BinOp::Mul, Operand::Reg(r(1)), Operand::Imm(imm)),
                0xd3 | 0xdb => (BinOp::Div, Operand::Reg(r(1)), Operand::Imm(imm)),
                0xd4 | 0xdc => (BinOp::Rem, Operand::Reg(r(1)), Operand::Imm(imm)),
                0xd5 | 0xdd => (BinOp::And, Operand::Reg(r(1)), Operand::Imm(imm)),
                0xd6 | 0xde => (BinOp::Or, Operand::Reg(r(1)), Operand::Imm(imm)),
                0xd7 | 0xdf => (BinOp::Xor, Operand::Reg(r(1)), Operand::Imm(imm)),
                0xe0 => (BinOp::Shl, Operand::Reg(r(1)), Operand::Imm(imm)),
                0xe1 => (BinOp::Shr, Operand::Reg(r(1)), Operand::Imm(imm)),
                _ => (BinOp::Ushr, Operand::Reg(r(1)), Operand::Imm(imm)),
            };
            IrOp::BinOp {
                kind: BinKind::I32,
                op: binop,
                dst: r(0),
                lhs,
                rhs,
            }
        }
        _ => return Err(ExtractError::Skip(SkipReason::UnsupportedOpcode)),
    })
}

#[cfg(test)]
pub(crate) mod test_util {
    use crate::model::CodeItem;

    pub fn code(insns: Vec<u16>, registers: u16) -> CodeItem {
        CodeItem {
            registers_size: registers,
            ins_size: 0,
            outs_size: 0,
            debug_info_off: 0,
            debug_info: None,
            insns,
            tries: Vec::new(),
            handlers: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::code;
    use super::*;
    use crate::model::{CatchHandler, TryItem};

    #[test]
    fn cfg_straight_line_and_conditional() {
        // const/4 v0,1 ; if-eqz v0,+2 ; const/4 v1,2 ; return-void
        let c = code(vec![0x1012, 0x0038, 3, 0x2012, 0x000e], 2);
        let cfg = build_cfg(&c).unwrap();
        let starts: Vec<usize> = cfg.blocks.iter().map(|b| b.start_pc).collect();
        assert_eq!(starts, vec![0, 3, 4]);
        assert!(cfg.blocks.iter().all(|b| b.reachable));
        assert_eq!(
            cfg.blocks[0].successors,
            vec![
                Successor {
                    target_pc: 4,
                    kind: EdgeKind::Branch
                },
                Successor {
                    target_pc: 3,
                    kind: EdgeKind::Fallthrough
                },
            ]
        );
        assert_eq!(cfg.block_index_of(3), Some(1));
        assert_eq!(cfg.block_index_of(4), Some(2));
    }

    #[test]
    fn cfg_loop_and_unreachable() {
        // const/4 v0,0 ; add-int/lit8 v0,v0,1 ; if-eqz v0,-3 (to pc1)
        // return-void ; const/4 v1,1 (unreachable) ; return-void
        let c = code(
            vec![
                0x0012,
                0x0001,
                0xd8,
                0x0038,
                (-2i16) as u16,
                0x000e,
                0x1012,
                0x000e,
            ],
            2,
        );
        // fix add-int/lit8 encoding: AA=v0, BB=v0, imm=1 -> unit2 0x0100
        let mut c = c;
        c.insns[1] = 0x00d8;
        c.insns[2] = 0x0100;
        let cfg = build_cfg(&c).unwrap();
        let starts: Vec<usize> = cfg.blocks.iter().map(|b| b.start_pc).collect();
        assert_eq!(starts, vec![0, 1, 5, 6]);
        assert!(cfg.blocks[0].reachable && cfg.blocks[1].reachable && cfg.blocks[2].reachable);
        assert!(!cfg.blocks[3].reachable);
        // loop back edge
        assert!(cfg.blocks[1].successors.contains(&Successor {
            target_pc: 1,
            kind: EdgeKind::Branch
        }));
    }

    #[test]
    fn cfg_packed_switch() {
        // packed-switch v0, +4 ; return-void ; nop ;
        // payload at 4: ident,size=2,first_key=10, targets +? relative
        // to switch pc0: case10 -> pc2, case11 -> pc3
        let insns = vec![
            0x002b, 4, 0,      // packed-switch v0, +4
            0x000e, // pc3 return-void (default + case11)
            0x0100, 2, 10, 0, 3, 0, 3, 0, // payload pc4..12, targets +3,+3
        ];
        let c = code(insns, 1);
        let cfg = build_cfg(&c).unwrap();
        let b0 = &cfg.blocks[0];
        assert!(b0.successors.contains(&Successor {
            target_pc: 3,
            kind: EdgeKind::SwitchCase(10)
        }));
        assert!(b0.successors.contains(&Successor {
            target_pc: 3,
            kind: EdgeKind::SwitchCase(11)
        }));
        assert!(b0.successors.contains(&Successor {
            target_pc: 3,
            kind: EdgeKind::SwitchDefault
        }));
    }

    #[test]
    fn cfg_try_exception_edges() {
        // const/4 v0,1 ; invoke-static {} ; return-void ;
        // handler: move-exception v0 ; return-void
        let mut c = code(vec![0x1012, 0x0071, 0, 0, 0x000e, 0x000d, 0x000e], 1);
        c.tries = vec![TryItem {
            start_addr: 0,
            insn_count: 4,
            handler_off: 0,
        }];
        c.handlers = vec![CatchHandler {
            offset: 0,
            pairs: vec![(3, 5)],
            catch_all_addr: None,
        }];
        let cfg = build_cfg(&c).unwrap();
        assert!(cfg.blocks[0].successors.contains(&Successor {
            target_pc: 5,
            kind: EdgeKind::Exception
        }));
        let handler_block = cfg.blocks.iter().find(|b| b.start_pc == 5).unwrap();
        assert!(handler_block.reachable);
    }

    #[test]
    fn cfg_rejects_bad_targets() {
        // goto +5 lands mid-instruction / past end
        let c = code(vec![0x0528, 0x000e], 1);
        assert!(matches!(
            build_cfg(&c),
            Err(ExtractError::Malformed { pc: 0, .. })
        ));
        // switch payload ident mismatch
        let c = code(vec![0x002b, 3, 0, 0x000e], 1);
        assert!(matches!(
            build_cfg(&c),
            Err(ExtractError::Malformed { pc: 0, .. })
        ));
        // handler not on boundary
        let mut c = code(vec![0x1012, 0x000e], 1);
        c.tries = vec![TryItem {
            start_addr: 0,
            insn_count: 1,
            handler_off: 0,
        }];
        c.handlers = vec![CatchHandler {
            offset: 0,
            pairs: vec![],
            catch_all_addr: Some(9),
        }];
        assert!(build_cfg(&c).is_err());
    }

    #[test]
    fn decode_regs_formats() {
        let cases: &[(&[u16], &[u16])] = &[
            (&[0x2112], &[1]),                  // const/4 v1
            (&[0x2101], &[1, 2]),               // move v1, v2
            (&[0x0002, 300], &[0, 300]),        // move/from16
            (&[0x0003, 300, 400], &[300, 400]), // move/16
            (&[0x0190, 0x0302], &[1, 2, 3]),    // add-int v1,v2,v3
            (&[0x32d8, 0x0504], &[0x32, 4]),    // add-int/lit8 (AA=0x32)
        ];
        for (insns, want) in cases {
            let scanned = opcode::scan(insns).unwrap();
            assert_eq!(&decode_regs(insns, &scanned[0]), want, "{insns:04x?}");
        }
        // 35c with count 3, G=9: unit = op | G<<8 | count<<12
        let insns = [0x396e, 7, 0x0321];
        let scanned = opcode::scan(&insns).unwrap();
        assert_eq!(decode_regs(&insns, &scanned[0]), vec![1, 2, 3]);
        // 35c count 5 uses G as fifth argument
        let insns = [0x596e, 7, 0x4321];
        let scanned = opcode::scan(&insns).unwrap();
        assert_eq!(decode_regs(&insns, &scanned[0]), vec![1, 2, 3, 4, 9]);
        // 3rc range
        let insns = [0x0374, 7, 10];
        let scanned = opcode::scan(&insns).unwrap();
        assert_eq!(decode_regs(&insns, &scanned[0]), vec![10, 11, 12]);
    }
    struct TestSymbols {
        methods: BTreeMap<u32, MethodSig>,
        types: BTreeMap<u32, String>,
        fields: BTreeMap<u32, String>,
    }
    impl Symbols for TestSymbols {
        fn method(&self, idx: u32) -> Option<MethodSig> {
            self.methods.get(&idx).cloned()
        }
        fn type_descriptor(&self, idx: u32) -> Option<String> {
            self.types.get(&idx).cloned()
        }
        fn field_descriptor(&self, idx: u32) -> Option<String> {
            self.fields.get(&idx).cloned()
        }
    }
    fn symbols() -> TestSymbols {
        let mut methods = BTreeMap::new();
        // 0: String.<init>([B)V, 1: Object.toString()Ljava/lang/String;
        // 2: static sink(Ljava/lang/Object;)V, 3: static id(I)I
        methods.insert(
            0,
            MethodSig {
                class_descriptor: "Ljava/lang/String;".into(),
                name: "<init>".into(),
                params: vec!["[B".into()],
                return_descriptor: "V".into(),
            },
        );
        methods.insert(
            1,
            MethodSig {
                class_descriptor: "Ljava/lang/Object;".into(),
                name: "toString".into(),
                params: vec![],
                return_descriptor: "Ljava/lang/String;".into(),
            },
        );
        methods.insert(
            2,
            MethodSig {
                class_descriptor: "Lx/A;".into(),
                name: "sink".into(),
                params: vec!["Ljava/lang/Object;".into()],
                return_descriptor: "V".into(),
            },
        );
        methods.insert(
            3,
            MethodSig {
                class_descriptor: "Lx/A;".into(),
                name: "id".into(),
                params: vec!["I".into()],
                return_descriptor: "I".into(),
            },
        );
        methods.insert(
            4,
            MethodSig {
                class_descriptor: "Lx/A;".into(),
                name: "<init>".into(),
                params: vec![],
                return_descriptor: "V".into(),
            },
        );
        let mut types = BTreeMap::new();
        types.insert(0, "Ljava/lang/String;".to_string());
        types.insert(1, "Lx/A;".to_string());
        let mut fields = BTreeMap::new();
        fields.insert(0, "Z".to_string());
        fields.insert(1, "C".to_string());
        TestSymbols {
            methods,
            types,
            fields,
        }
    }
    fn static_sig(params: &[&str]) -> Signature {
        Signature {
            is_static: true,
            is_synchronized: false,
            this_descriptor: None,
            params: params.iter().map(|s| s.to_string()).collect(),
            return_descriptor: "V".into(),
        }
    }

    #[test]
    fn infer_entry_params_and_arithmetic() {
        // static (IJLjava/lang/String;)V, registers=6, ins=4:
        // v2=I, v3..v4=J, v5=String
        // add-int v0, v2, v2 ; return-void
        let mut c = code(vec![0x0090, 0x0202, 0x000e], 6);
        c.ins_size = 4;
        let a = analyze_types(
            &c,
            &static_sig(&["I", "J", "Ljava/lang/String;"]),
            &symbols(),
        )
        .unwrap();
        assert_eq!(a.block_entry[0][2], RegType::Scalar32);
        assert_eq!(a.block_entry[0][3], RegType::Scalar64);
        assert_eq!(a.block_entry[0][5], RegType::Ref);
        assert!(!a.ambiguous_zero && !a.string_unpairable);
    }

    #[test]
    fn infer_const_zero_ref_only_and_scalar_only() {
        // const/4 v0,0 ; invoke-static {v0}, sink(Object) ; return-void
        let c = code(vec![0x0012, 0x1071, 2, 0x0000, 0x000e], 1);
        let a = analyze_types(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(!a.ambiguous_zero);
        // const/4 v0,0 ; add-int/lit8 v0,v0,1 ; if-eqz v0,-2 ; return
        let c = code(
            vec![0x0012, 0x00d8, 0x0100, 0x0038, (-2i16) as u16, 0x000e],
            1,
        );
        let a = analyze_types(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(!a.ambiguous_zero);
    }

    #[test]
    fn infer_const_zero_ambiguous_both_contexts() {
        // const/4 v0,0 ; invoke-static {v0}, sink ; add-int v1,v0,v0 ; return
        let c = code(vec![0x0012, 0x1071, 2, 0x0000, 0x0190, 0x0000, 0x000e], 2);
        let a = analyze_types(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(a.ambiguous_zero);
        assert_eq!(
            check_cfg_eligibility(&c, &static_sig(&[]), &symbols()),
            Err(SkipReason::AmbiguousZeroType)
        );
    }

    #[test]
    fn infer_const_zero_merge_with_scalar_ambiguous() {
        // const/4 v1,1 ; if-eqz v1,+4 ; const/4 v0,0 ; goto +2 ;
        // const/4 v0,5 ; invoke-static {v0}, sink ; return-void
        let c = code(
            vec![
                0x1112, // const/4 v1, 1
                0x0138, 4,      // if-eqz v1, +4 -> pc6
                0x0012, // const/4 v0, 0
                0x0228, // goto +2 -> pc6
                0x5012, // const/4 v0, 5 (pc5, unreachable fallthrough target is 6)
                0x1071, 2, 0x0000, // pc6 invoke-static sink(v0)
                0x000e,
            ],
            2,
        );
        // pc layout: 0,1-2,3,4,5,6-8,9 ; branch to 5, goto to 6:
        let mut c = c;
        c.insns[2] = 4; // if-eqz at pc1 -> pc5
        let a = analyze_types(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(a.ambiguous_zero, "null/scalar merge must be ambiguous");
    }

    #[test]
    fn infer_string_init_paired_via_move_object() {
        // new-instance v0, String ; move-object v1, v0 ;
        // const/4 v2, 0 (byte[] arg as null) ;
        // invoke-direct {v1, v2}, String.<init>([B) ; return-void
        let c = code(
            vec![
                0x0022, 0,      // new-instance v0, type0
                0x0107, // move-object v1, v0
                0x2012, // const/4 v2, 0
                0x2170, 0, 0x0021, // invoke-direct {v1,v2}, method0
                0x000e,
            ],
            3,
        );
        let a = analyze_types(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(!a.string_unpairable);
        assert!(a.has_string_uninit);
    }

    #[test]
    fn infer_string_init_unpairable_escape_and_merge() {
        // new-instance v0, String ; invoke-static {v0}, sink ; return
        let c = code(vec![0x0022, 0, 0x1071, 2, 0x0000, 0x000e], 1);
        let a = analyze_types(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(a.string_unpairable);
        assert_eq!(
            check_cfg_eligibility(&c, &static_sig(&[]), &symbols()),
            Err(SkipReason::StringInitUnpairable)
        );
        // new-instance v0,String ; return-void (never initialized)
        let c = code(vec![0x0022, 0, 0x000e], 1);
        let a = analyze_types(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(a.string_unpairable);
    }

    #[test]
    fn infer_move_result_and_wide_invoke_args() {
        // invoke-static {v0}, id(I)I ; move-result v1 ; return-void
        // with param I in v0 (registers=2, ins=1 -> param at v1? use
        // registers=2 ins=1: param slot v1; adjust: const first)
        let c = code(vec![0x1012, 0x1071, 3, 0x0000, 0x010a, 0x000e], 2);
        let a = analyze_types(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(!a.ambiguous_zero);
    }
    fn ops(m: &ExtractedMethod) -> Vec<IrOp> {
        m.instrs.iter().map(|i| i.op.clone()).collect()
    }

    #[test]
    fn lower_constants_and_arithmetic_normalized() {
        // const/4 v0,3 ; const/high16 v1, 0x1234 ;
        // add-int/2addr v0, v1 ; rsub-int/lit8 v2, v0, 10 ;
        // const-wide/high16 v3, 1 ; return-void
        let c = code(
            vec![
                0x3012, // const/4 v0, 3
                0x0115, 0x1234, // const/high16 v1
                0x10b0, // add-int/2addr v0, v1
                0x02d9, 0x0a00, // rsub-int/lit8 v2, v0, 10
                0x0319, 1, // const-wide/high16 v3, 1
                0x000e,
            ],
            5,
        );
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(
            ops(&m),
            vec![
                IrOp::Const32 { dst: 0, value: 3 },
                IrOp::Const32 {
                    dst: 1,
                    value: 0x1234_0000
                },
                IrOp::BinOp {
                    kind: BinKind::I32,
                    op: BinOp::Add,
                    dst: 0,
                    lhs: Operand::Reg(0),
                    rhs: Operand::Reg(1),
                },
                IrOp::BinOp {
                    kind: BinKind::I32,
                    op: BinOp::Sub,
                    dst: 2,
                    lhs: Operand::Imm(10),
                    rhs: Operand::Reg(0),
                },
                IrOp::Const64 {
                    dst: 3,
                    value: 1i64 << 48
                },
                IrOp::ReturnVoid,
            ]
        );
        assert_eq!(m.instrs[2].op.canonical_opcode(), Some(0x20));
        assert_eq!(m.instrs[3].op.canonical_opcode(), Some(0x43)); // BIN_I32_IMM
    }

    #[test]
    fn lower_const_null_vs_zero_and_if_obj() {
        // const/4 v0,0 ; if-eqz v0,+2 ; const/4 v1,1 ; return-void
        // v0 only compared against null -> CONST_NULL + IF_OBJZ
        let c = code(vec![0x0012, 0x0038, 3, 0x1112, 0x000e], 2);
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(ops(&m)[0], IrOp::ConstNull { dst: 0 });
        assert_eq!(
            ops(&m)[1],
            IrOp::If {
                obj: true,
                zero: true,
                cond: 0,
                lhs: 0,
                rhs: None,
                target_pc: 4,
            }
        );
        assert_eq!(ops(&m)[1].canonical_opcode(), Some(0x18));
        // scalar zero: const/4 v0,0 ; add-int/lit8 v0,v0,1 ; return
        let c = code(vec![0x0012, 0x00d8, 0x0100, 0x000e], 1);
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(ops(&m)[0], IrOp::Const32 { dst: 0, value: 0 });
    }

    #[test]
    fn lower_new_object_fusion_and_string_alias() {
        // new-instance v0, String ; const/4 v1,0 ;
        // invoke-direct {v0,v1}, String.<init> -- not adjacent,
        // no fusion, has_string_uninit set
        let c = code(vec![0x0022, 0, 0x0112, 0x2170, 0, 0x0010, 0x000e], 2);
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert!(matches!(ops(&m)[0], IrOp::NewInstance { .. }));
        assert!(m.has_string_uninit);
        // adjacent: new-instance v0, A ; invoke-direct {v0}, <init>
        // (method4 is A.<init>() in the fixture)
        let c = code(vec![0x0022, 1, 0x1070, 4, 0x0000, 0x000e], 1);
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(
            ops(&m)[0],
            IrOp::NewObject {
                dst: 0,
                type_idx: 1,
                method_idx: 4,
                args: vec![0],
            }
        );
        assert!(!m.has_string_uninit);
    }

    #[test]
    fn lower_switch_fill_array_and_tries() {
        // packed-switch v0,+4 ; return-void ; nop ;
        // payload size2 first_key=10 targets +3,+3 (to pc3)
        let c = code(vec![0x002b, 4, 0, 0x000e, 0x0100, 2, 10, 0, 3, 0, 3, 0], 1);
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(
            ops(&m)[0],
            IrOp::Switch {
                src: 0,
                cases: vec![(10, 3), (11, 3)],
                default_pc: 3,
            }
        );
        // fill-array-data v0, +3 ; return-void ;
        // payload width=1 size=3 data 01 02 03
        let c = code(
            vec![0x0026, 4, 0, 0x000e, 0x0300, 1, 3, 0, 0x0201, 0x0003],
            1,
        );
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(
            ops(&m)[0],
            IrOp::FillArray {
                array: 0,
                width: 1,
                data: vec![1, 2, 3],
            }
        );
        // try mapping
        let mut c = code(vec![0x1012, 0x000e, 0x000d, 0x000e], 1);
        c.tries = vec![TryItem {
            start_addr: 0,
            insn_count: 2,
            handler_off: 0,
        }];
        c.handlers = vec![CatchHandler {
            offset: 0,
            pairs: vec![(3, 2)],
            catch_all_addr: Some(2),
        }];
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(
            m.tries,
            vec![
                IrTry {
                    start_pc: 0,
                    end_pc: 2,
                    handler_pc: 2,
                    catch_type_idx: Some(3),
                },
                IrTry {
                    start_pc: 0,
                    end_pc: 2,
                    handler_pc: 2,
                    catch_type_idx: None,
                },
            ]
        );
    }

    #[test]
    fn lower_invoke_range_field_and_unsupported() {
        // invoke-static/range {v0..v0}, id(I)I ; move-result v1 ;
        // return-void ; param I at v1 (registers=2, ins=1) --
        // use const instead for arg
        let c = code(vec![0x5012, 0x0177, 3, 0, 0x010a, 0x000e], 2);
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(
            ops(&m)[1],
            IrOp::Invoke {
                kind: InvokeKind::Static,
                method_idx: 3,
                args: vec![0],
            }
        );
        // monitor-enter/exit lower to the canonical monitor ops
        let c = code(vec![0x001d, 0x001e, 0x000e], 1);
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        assert_eq!(
            ops(&m)[..2],
            [
                IrOp::Monitor {
                    enter: true,
                    reg: 0
                },
                IrOp::Monitor {
                    enter: false,
                    reg: 0
                }
            ]
        );
        // reachable fallthrough past the last instruction is a
        // validation skip, not a device kMissingReturn
        let c = code(vec![0x1012], 1);
        assert_eq!(
            lower_method(&c, &static_sig(&[]), &symbols()),
            Err(ExtractError::Skip(SkipReason::ValidationFailed))
        );
        // ambiguous zero surfaces as skip
        let c = code(vec![0x0012, 0x1071, 2, 0x0000, 0x0190, 0x0000, 0x000e], 2);
        assert_eq!(
            lower_method(&c, &static_sig(&[]), &symbols()),
            Err(ExtractError::Skip(SkipReason::AmbiguousZeroType))
        );
    }

    #[test]
    fn lower_precise_value_kinds() {
        // add-float v0,v1,v2 ; add-double v3,v4,v5 ;
        // aget-byte v0,v1,v2 ; iget-boolean v0,v1,field0 ;
        // sget-char v0,field1 ; return-void
        let c = code(
            vec![
                0x00a6, 0x0201, // add-float
                0x03ab, 0x0504, // add-double
                0x0048, 0x0201, // aget-byte
                0x1055, 0, // iget-boolean v0, v1, field 0
                0x0065, 1, // sget-char v0, field 1
                0x000e,
            ],
            6,
        );
        let m = lower_method(&c, &static_sig(&[]), &symbols()).unwrap();
        let o = ops(&m);
        assert!(matches!(
            o[0],
            IrOp::BinOp {
                kind: BinKind::F32,
                ..
            }
        ));
        assert_eq!(o[0].canonical_opcode(), Some(0x36));
        assert!(matches!(
            o[1],
            IrOp::BinOp {
                kind: BinKind::F64,
                ..
            }
        ));
        assert_eq!(o[1].canonical_opcode(), Some(0x3b));
        assert!(matches!(
            o[2],
            IrOp::ArrayGet {
                kind: ValueKind::Byte,
                ..
            }
        ));
        assert!(matches!(
            o[3],
            IrOp::FieldGet {
                kind: ValueKind::Bool,
                obj: Some(1),
                ..
            }
        ));
        assert_eq!(o[3].canonical_opcode(), Some(0x60));
        assert!(matches!(
            o[4],
            IrOp::FieldGet {
                kind: ValueKind::Char,
                obj: None,
                ..
            }
        ));
        assert_eq!(o[4].canonical_opcode(), Some(0x62));
        assert_eq!(ValueKind::Bool.code(), 1);
        assert_eq!(ValueKind::of_descriptor("S"), ValueKind::Short);
    }

    #[test]
    fn truncated_switch_and_fill_array_payloads_error_without_panic() {
        // Point 31t payloads at a `const` immediate (0x0100/0x0200/0x0300)
        // near the end of `insns` so `opcode::scan` succeeds and bounds
        // checks in `switch_cases` / `lower_one(0x26)` are exercised directly.
        // packed-switch (0x2b) at pc 0 -> payload_pc 5, len 6 (header truncated)
        let packed_hdr_trunc = code(vec![0x002b, 5, 0, 0x000e, 0x0013, 0x0100], 1);
        assert!(matches!(
            lower_method(&packed_hdr_trunc, &static_sig(&[]), &symbols()),
            Err(ExtractError::Malformed { pc: 0, .. })
        ));
        // packed-switch with size=2 (in `insns[6]=2` via `0x0213`) -> body truncated
        let packed_body_trunc = code(vec![0x002b, 5, 0, 0x000e, 0x0013, 0x0100, 2, 0], 1);
        assert!(matches!(
            lower_method(&packed_body_trunc, &static_sig(&[]), &symbols()),
            Err(ExtractError::Malformed { pc: 0, .. })
        ));

        // sparse-switch (0x2c) at pc 0 -> payload_pc 5, size=2 -> body truncated
        let sparse_trunc = code(vec![0x002c, 5, 0, 0x000e, 0x0013, 0x0200, 2, 0], 1);
        assert!(matches!(
            lower_method(&sparse_trunc, &static_sig(&[]), &symbols()),
            Err(ExtractError::Malformed { pc: 0, .. })
        ));

        // fill-array-data (0x26) at pc 0 -> payload_pc 5, len 8 < 5+4 (header truncated)
        let fill_hdr_trunc = code(vec![0x0026, 5, 0, 0x000e, 0x0013, 0x0300, 0x0013, 4], 1);
        assert!(matches!(
            lower_method(&fill_hdr_trunc, &static_sig(&[]), &symbols()),
            Err(ExtractError::Malformed { pc: 0, .. })
        ));
        // fill-array-data with header in bounds (`pc 5..9`) but data truncated
        let fill_body_trunc = code(
            vec![0x0026, 5, 0, 0x000e, 0x0014, 0x0300, 4, 0x0014, 2, 0],
            1,
        );
        assert!(matches!(
            lower_method(&fill_body_trunc, &static_sig(&[]), &symbols()),
            Err(ExtractError::Malformed { pc: 0, .. })
        ));
    }

    #[test]
    fn trims_unreachable_trailing_alignment_nop_and_rejects_duplicate_switch_keys() {
        // packed-switch v0 at pc 0 -> payload at pc 6 (even, aligned after
        // return-void at pc 4 and alignment nop at pc 5).
        // pc 0..3: packed-switch v0, +6 (default_pc = 3)
        // pc 3: return-void
        // pc 4: return-void (target of switch case 0)
        // pc 5: nop (alignment padding before payload at pc 6)
        // pc 6..12: packed-switch-payload (ident=0x0100, size=1, first_key=0, off=4)
        let mut with_trailing_nop = code(
            vec![
                0x002b, 6, 0, // packed-switch v0 -> pc 6
                0x000e,       // return-void (default)
                0x000e,       // return-void (case 0)
                0x0000,       // trailing alignment nop
                0x0100, 1, 0, 0, 4, 0, // packed-switch payload
            ],
            1,
        );
        with_trailing_nop.ins_size = 1;
        let lowered = lower_method(&with_trailing_nop, &static_sig(&["I"]), &symbols()).unwrap();
        assert!(!matches!(
            lowered.instrs.last().map(|i| &i.op),
            Some(IrOp::Nop)
        ));
        assert_eq!(lowered.instrs.len(), 3);

        // sparse-switch with duplicate keys must be rejected by validate_ir.
        let mut dup_switch = code(
            vec![
                0x002c, 4, 0, // sparse-switch v0 -> pc 4
                0x000e,       // return-void (default)
                0x0200, 2,    // sparse-switch payload, size=2
                7, 0, 7, 0,   // keys: 7, 7 (not strictly ascending)
                3, 0, 3, 0,   // targets: pc 3, pc 3
            ],
            1,
        );
        dup_switch.ins_size = 1;
        assert_eq!(
            lower_method(&dup_switch, &static_sig(&["I"]), &symbols()),
            Err(ExtractError::Skip(SkipReason::ValidationFailed))
        );
    }

    #[test]
    fn branch_target_rejects_truncated_instruction() {
        let insn = Instruction {
            pc: 0,
            len: 2,
            opcode: 0x29,
            payload: None,
        };
        assert_eq!(branch_target(&[0x0029], &insn), None);
    }
}
