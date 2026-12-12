//! Dalvik stub generation for extracted methods (`docs/shield-dex.md` §6).
//!
//! A stub keeps the original method signature and access flags in
//! `class_data_item`; only its `code_item` is replaced. The generated
//! body packs the receiver and arguments for the fixed
//! `VmpRuntime.exec*` bridge contract, using six low work registers so
//! every `35c` invoke operand stays in the 4-bit register range even
//! when the original parameter area is wider than 16 registers.
//!
//! This module only emits bytecode. Resolving or injecting the bridge
//! symbols belongs to the remapping pass, which supplies the final
//! indices through [`BridgeSymbols`].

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

    fn is_wide(self) -> bool {
        self.slots() == 2
    }

    fn boxing_index(self) -> Option<usize> {
        match self {
            Self::Boolean => Some(0),
            Self::Byte => Some(1),
            Self::Char => Some(2),
            Self::Short => Some(3),
            Self::Int => Some(4),
            Self::Long => Some(5),
            Self::Float => Some(6),
            Self::Double => Some(7),
            Self::Void | Self::Object => None,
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

/// Final DEX indices for the symbols a stub references.
///
/// `exec_methods` is ordered as the bridge contract in §6.1:
/// void, boolean, byte, char, short, int, long, float, double, object.
/// `boxing_methods` is ordered boolean, byte, char, short, int, long,
/// float, double, matching the corresponding `valueOf` overloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeSymbols {
    pub object_array_type: u32,
    pub exec_methods: [u32; 10],
    pub boxing_methods: [u32; 8],
}

impl BridgeSymbols {
    fn exec_method(&self, kind: Kind) -> u32 {
        let index = match kind {
            Kind::Void => 0,
            Kind::Boolean => 1,
            Kind::Byte => 2,
            Kind::Char => 3,
            Kind::Short => 4,
            Kind::Int => 5,
            Kind::Long => 6,
            Kind::Float => 7,
            Kind::Double => 8,
            Kind::Object => 9,
        };
        self.exec_methods[index]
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

fn push_const_null(insns: &mut Vec<u16>, reg: u8) {
    insns.push(0x0012 | (u16::from(reg) << 8));
}

fn push_move_from16(insns: &mut Vec<u16>, opcode: u8, dst: u8, src: u16) {
    // move*/from16 vAA, vBBBB (22x)
    insns.push(u16::from(opcode) | (u16::from(dst) << 8));
    insns.push(src);
}

fn push_invoke_static(insns: &mut Vec<u16>, method_idx: u32, regs: &[u8]) -> Result<(), StubError> {
    debug_assert!(regs.len() <= 5);
    let mut packed = 0u16;
    for (i, reg) in regs.iter().enumerate().take(4) {
        packed |= u16::from(*reg) << (4 * i);
    }
    if regs.len() == 5 {
        packed |= u16::from(regs[4]) << 12;
    }
    // invoke-static {vC, vD, vE, vF, vG}, meth@BBBB (35c):
    // first unit is A|G|op, where A is the argument count.
    let fifth = if regs.len() == 5 { regs[4] } else { 0 };
    insns.push(0x0071 | ((regs.len() as u16) << 12) | (u16::from(fifth) << 8));
    insns.push(checked_index(method_idx)?);
    insns.push(packed & 0x0fff);
    Ok(())
}

/// Generate the replacement `code_item` for one extracted method.
///
/// The layout is the §6.2 low-register layout:
/// `registers_size = 6 + ins_size`, `outs_size = 3`, no tries and no
/// debug info. Primitive parameters are boxed through their wrapper
/// `valueOf` method; wide parameters occupy the `v4, v5` pair during
/// boxing. Reference returns other than `Ljava/lang/Object;` are
/// narrowed with `check-cast` after `execObject`.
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
    let ins_size = u32::from(!spec.is_static)
        + parameter_kinds
            .iter()
            .map(|kind| u32::from(kind.slots()))
            .sum::<u32>();
    if ins_size > u32::from(u16::MAX - 6) {
        return Err(StubError::TooManyRegisters { ins_size });
    }
    let ins_size = ins_size as u16;

    // Validate every referenced index before emitting anything.
    checked_index(symbols.object_array_type)?;
    checked_index(symbols.exec_method(return_kind))?;
    for kind in &parameter_kinds {
        if let Some(index) = kind.boxing_index() {
            checked_index(symbols.boxing_methods[index])?;
        }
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
        push_move_from16(&mut insns, 0x08, 1, 6); // move-object/from16 v1, p0
    }

    if parameter_kinds.is_empty() {
        push_const_null(&mut insns, 2);
    } else {
        push_const_small(&mut insns, 3, parameter_kinds.len() as u32);
        // new-array vA, vB, type@CCCC (22c): v2, v3, Object[]
        insns.push(0x3223);
        insns.push(checked_index(symbols.object_array_type)?);

        let mut param_reg = 6 + u16::from(!spec.is_static);
        for (index, kind) in parameter_kinds.iter().enumerate() {
            match kind.boxing_index() {
                Some(boxing) => {
                    let opcode = if kind.is_wide() { 0x05 } else { 0x02 };
                    push_move_from16(&mut insns, opcode, 4, param_reg);
                    let regs: &[u8] = if kind.is_wide() { &[4, 5] } else { &[4] };
                    push_invoke_static(&mut insns, symbols.boxing_methods[boxing], regs)?;
                    insns.push(0x040c); // move-result-object v4
                }
                None => push_move_from16(&mut insns, 0x08, 4, param_reg),
            }
            push_const_small(&mut insns, 3, index as u32);
            insns.push(0x044d); // aput-object v4, v2, v3 (23x)
            insns.push(0x0302);
            param_reg += kind.slots();
        }
    }

    push_invoke_static(&mut insns, symbols.exec_method(return_kind), &[0, 1, 2])?;
    match return_kind {
        Kind::Void => insns.push(0x000e), // return-void
        Kind::Long | Kind::Double => {
            insns.push(0x000b); // move-result-wide v0
            insns.push(0x0010); // return-wide v0
        }
        Kind::Object => {
            insns.push(0x000c); // move-result-object v0
            if spec.return_descriptor != "Ljava/lang/Object;" {
                let type_idx = spec.return_type_idx.expect("validated above");
                insns.push(0x001f); // check-cast v0, type@BBBB (21c)
                insns.push(checked_index(type_idx)?);
            }
            insns.push(0x0011); // return-object v0
        }
        _ => {
            insns.push(0x000a); // move-result v0
            insns.push(0x000f); // return v0
        }
    }

    Ok(CodeItem {
        registers_size: 6 + ins_size,
        ins_size,
        outs_size: 3,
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
            object_array_type: 40,
            exec_methods: [100, 101, 102, 103, 104, 105, 106, 107, 108, 109],
            boxing_methods: [200, 201, 202, 203, 204, 205, 206, 207],
        }
    }

    fn spec(parameters: &[&str], return_descriptor: &str) -> StubSpec {
        StubSpec {
            method_id: 7,
            is_static: false,
            parameters: parameters.iter().map(|s| s.to_string()).collect(),
            return_descriptor: return_descriptor.to_string(),
            return_type_idx: Some(41),
        }
    }

    #[test]
    fn instance_object_return_matches_bridge_layout() {
        let code = generate_stub(
            &spec(&["I", "J", "Ljava/lang/String;"], "Ljava/lang/String;"),
            &symbols(),
        )
        .unwrap();
        assert_eq!(code.registers_size, 11);
        assert_eq!(code.ins_size, 5);
        assert_eq!(code.outs_size, 3);
        assert!(code.tries.is_empty() && code.handlers.is_empty());
        assert!(code.debug_info.is_none());
        // The whole stream scans as valid Dalvik with no payloads.
        let scanned = opcode::scan(&code.insns).unwrap();
        assert!(scanned.iter().all(|insn| insn.payload.is_none()));
        // Integer.valueOf, Long.valueOf, execObject in order.
        let methods: Vec<u32> = scanned
            .iter()
            .flat_map(|insn| opcode::index_operands(&code.insns, insn.pc).unwrap())
            .filter(|(kind, _)| *kind == opcode::IndexKind::Method)
            .map(|(_, idx)| idx)
            .collect();
        assert_eq!(methods, vec![204, 205, 109]);
        // check-cast immediately before return-object.
        assert_eq!(&code.insns[code.insns.len() - 3..], &[0x001f, 41, 0x0011]);
    }

    #[test]
    fn static_void_without_parameters_allocates_no_array() {
        let mut s = spec(&[], "V");
        s.is_static = true;
        let code = generate_stub(&s, &symbols()).unwrap();
        assert_eq!(code.registers_size, 6);
        assert_eq!(code.ins_size, 0);
        // const v0, id; const/4 v1, 0; const/4 v2, 0;
        // invoke-static execVoid; return-void
        assert_eq!(
            code.insns,
            vec![0x0014, 7, 0, 0x0112, 0x0212, 0x3071, 100, 0x0210, 0x000e]
        );
    }

    #[test]
    fn eight_arguments_use_const16_for_length_and_index() {
        let params = ["I"; 8];
        let code = generate_stub(&spec(&params, "I"), &symbols()).unwrap();
        // const/16 v3, 8 appears for the array length and index 7 is
        // still const/4; a ninth argument would switch its index too.
        assert!(code.insns.windows(2).any(|w| w == [0x0313, 8]));
        let params = ["I"; 9];
        let code = generate_stub(&spec(&params, "I"), &symbols()).unwrap();
        assert!(code.insns.windows(2).any(|w| w == [0x0313, 9]));
        assert!(code.insns.windows(2).any(|w| w == [0x0313, 8]));
    }

    #[test]
    fn primitive_returns_dispatch_to_exact_exec_entry() {
        for (descriptor, exec) in [
            ("Z", 101),
            ("B", 102),
            ("C", 103),
            ("S", 104),
            ("I", 105),
            ("J", 106),
            ("F", 107),
            ("D", 108),
        ] {
            let code = generate_stub(&spec(&[], descriptor), &symbols()).unwrap();
            assert!(code.insns.contains(&(exec as u16)), "{descriptor}");
            let wide = matches!(descriptor, "J" | "D");
            assert_eq!(
                code.insns[code.insns.len() - 2],
                if wide { 0x000b } else { 0x000a }
            );
            assert_eq!(
                code.insns[code.insns.len() - 1],
                if wide { 0x0010 } else { 0x000f }
            );
        }
        // Object return needs no check-cast.
        let code = generate_stub(&spec(&[], "Ljava/lang/Object;"), &symbols()).unwrap();
        assert!(!code.insns.contains(&0x001f));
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
        bad_symbols.exec_methods[0] = 70_000;
        let mut s = spec(&[], "V");
        s.is_static = true;
        assert_eq!(
            generate_stub(&s, &bad_symbols),
            Err(StubError::IndexTooLarge { index: 70_000 })
        );
    }
}
