//! Pass 2 extraction (`docs/shield-dex.md` §5): basic-block CFG
//! construction, lightweight forward type inference, and canonical
//! VMP IR lowering.
//!
//! Register numbering is preserved 1:1 with the Dalvik code item
//! (§5.1); wide values live in the starting slot and the following
//! slot is left untouched. The IR is a structured enum, not wire
//! bytes: `protocol/shld_spec.toml` currently assigns canonical
//! opcodes only for the first ISA slice (through `MUL_I32`), so
//! [`IrOp::canonical_opcode`] returns `None` for IR ops whose
//! canonical number is not assigned yet. Byte emission
//! (`shld_emit.rs`) lands with the rest of the ISA table.

use std::collections::BTreeMap;
use std::fmt;

use crate::model::CodeItem;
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
        0x0e..=0x11 | 0x1d | 0x1e | 0x27 => vec![a8],
        // 22x: AA, BBBB
        0x02 | 0x05 | 0x08 => vec![a8, insns[pc + 1]],
        // 32x: AAAA, BBBB
        0x03 | 0x06 | 0x09 => vec![insns[pc + 1], insns[pc + 2]],
        // 21t/21s/21h/21c/31i/31t/31c/51l: AA only (second operand is
        // an immediate, index, or payload offset)
        0x13..=0x1c | 0x1f | 0x22 | 0x26 | 0x2b | 0x2c | 0x38..=0x3d | 0x60..=0x6d => vec![a8],
        // 23x: AA, BB, CC
        0x2d..=0x31 | 0x44..=0x51 | 0x90..=0xaf => {
            vec![a8, (insns[pc + 1] & 0xff) as u16, (insns[pc + 1] >> 8) as u16]
        }
        // 22b: AA, BB, imm8
        0xd8..=0xe2 => vec![a8, (insns[pc + 1] & 0xff) as u16],
        // 22t/22s/22c: A, B nibbles
        0x20 | 0x23 | 0x32..=0x37 | 0x52..=0x5f | 0xd0..=0xd7 => vec![a4, b4],
        // 35c: count in bits 12-15, G in bits 8-11, C..F nibbles in
        // the third code unit; argument order is C, D, E, F, G.
        0x24 | 0x6e..=0x72 | 0xfc => {
            let count = ((unit >> 12) & 0xf) as usize;
            let w = insns[pc + 2];
            let mut regs = vec![
                (w & 0xf) as u16,
                ((w >> 4) & 0xf) as u16,
                ((w >> 8) & 0xf) as u16,
                ((w >> 12) & 0xf) as u16,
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
                (w & 0xf) as u16,
                ((w >> 4) & 0xf) as u16,
                ((w >> 8) & 0xf) as u16,
                ((w >> 12) & 0xf) as u16,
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
        0x28 => (insns[insn.pc] >> 8) as u8 as i8 as i64,
        0x29 | 0x32..=0x3d => insns[insn.pc + 1] as i16 as i64,
        0x2a => decode_u32(insns, insn.pc) as i32 as i64,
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
pub fn switch_cases(
    insns: &[u16],
    insn: &Instruction,
) -> Result<Vec<(i32, usize)>, ExtractError> {
    let payload_pc = insn.pc as i64 + decode_u32(insns, insn.pc) as i32 as i64;
    let want = if insn.opcode == 0x2b {
        PayloadKind::PackedSwitch
    } else {
        PayloadKind::SparseSwitch
    };
    let payload_pc = check_payload(insns, insn.pc, payload_pc, want)?;
    let size = insns[payload_pc + 1] as usize;
    let mut out = Vec::with_capacity(size);
    if want == PayloadKind::PackedSwitch {
        let first_key = decode_u32(insns, payload_pc + 1) as i32;
        for i in 0..size {
            let off = decode_u32(insns, payload_pc + 3 + i * 2) as i32;
            out.push((first_key.wrapping_add(i as i32), target(insn.pc, off)?));
        }
    } else {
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
            return Err(malformed(from, "branch target is not an instruction boundary"));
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
            let t = check_target(insn.pc, branch_target(insns, insn).unwrap())?;
            leaders.insert(t);
            succ.push(Successor {
                target_pc: t,
                kind: EdgeKind::Branch,
            });
        } else if is_conditional_branch(insn.opcode) {
            let t = check_target(insn.pc, branch_target(insns, insn).unwrap())?;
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
            return Err(malformed(addr, "handler address is not an instruction boundary"));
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
                    let mut addrs: Vec<usize> = handler
                        .pairs
                        .iter()
                        .map(|&(_, a)| a as usize)
                        .collect();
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
            vec![0x0012, 0x0001, 0xd8, 0x0038, (-2i16) as u16, 0x000e, 0x1012, 0x000e],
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
        assert!(cfg.blocks[1]
            .successors
            .contains(&Successor {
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
            0x002b, 4, 0, // packed-switch v0, +4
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
            (&[0x2112], &[1]),               // const/4 v1
            (&[0x2101], &[1, 2]),            // move v1, v2
            (&[0x0002, 300], &[0, 300]),     // move/from16
            (&[0x0003, 300, 400], &[300, 400]), // move/16
            (&[0x0190, 0x0302], &[1, 2, 3]), // add-int v1,v2,v3
            (&[0x32d8, 0x0504], &[0x32, 4]), // add-int/lit8 (AA=0x32)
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
}
