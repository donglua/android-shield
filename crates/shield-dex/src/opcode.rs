//! Dalvik instruction format table, pseudo-instruction payload skipping,
//! and the phase-1 support whitelist (`docs/shield-dex.md` §4.2, §4.3).
//!
//! The table covers every assigned opcode in DEX v35–v40. Unassigned
//! opcode bytes report `None` from [`opcode_info`] and are rejected by
//! [`instruction_len`] / [`scan`], so a scan either walks the whole
//! stream exactly or fails at the offending `pc` — it never guesses a
//! length and desynchronizes.

use std::fmt;

/// Dalvik instruction format. The leading digit is the length in 16-bit
/// code units; see [`Format::len_units`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F45cc,
    F4rcc,
    F51l,
}

impl Format {
    /// Instruction length in 16-bit code units.
    pub fn len_units(self) -> usize {
        use Format::*;
        match self {
            F10x | F12x | F11n | F11x | F10t => 1,
            F20t | F22x | F21t | F21s | F21h | F21c | F23x | F22b | F22t | F22s | F22c => 2,
            F30t | F32x | F31i | F31t | F31c | F35c | F3rc => 3,
            F45cc | F4rcc => 4,
            F51l => 5,
        }
    }
}

/// Which ID table an instruction's index operand references, if any.
/// Remapping (`remap.rs`, later work package) rewrites exactly these
/// operands; everything else in the stream is index-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexKind {
    String,
    Type,
    Field,
    Method,
    Proto,
    CallSite,
    MethodHandle,
}

/// Static description of one assigned opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcodeInfo {
    pub opcode: u8,
    pub name: &'static str,
    pub format: Format,
    /// Primary index operand kind; `None` when the instruction carries
    /// no ID-table index. `invoke-polymorphic*` additionally carries a
    /// proto index — see [`index_operands`].
    pub index_kind: Option<IndexKind>,
}

impl OpcodeInfo {
    /// Phase-1 support whitelist (§4.3 `UNSUPPORTED_OPCODE`):
    /// `invoke-custom*`, `invoke-polymorphic*`, `const-method-handle`,
    /// `const-method-type`, and `monitor-enter` / `monitor-exit`
    /// (block-level locking is not enabled in phase 1) are unsupported.
    /// Every other assigned opcode is supported.
    pub fn is_supported(self) -> bool {
        !matches!(
            self.opcode,
            0x1d | 0x1e | 0xfa | 0xfb | 0xfc | 0xfd | 0xfe | 0xff
        )
    }
}

/// Why scanning an instruction stream failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpcodeError {
    /// Unassigned opcode byte at `pc`.
    UnknownOpcode { pc: usize, opcode: u8 },
    /// Instruction or payload at `pc` extends past the end of `insns`.
    Truncated { pc: usize },
    /// `0x00` opcode with an unrecognized payload identifier in the
    /// high byte (only 0x00 nop, 0x01 packed-switch, 0x02
    /// sparse-switch, 0x03 fill-array-data are defined).
    BadPayloadIdent { pc: usize, ident: u16 },
}

impl fmt::Display for OpcodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpcodeError::UnknownOpcode { pc, opcode } => {
                write!(f, "unknown Dalvik opcode {opcode:#04x} at pc {pc}")
            }
            OpcodeError::Truncated { pc } => {
                write!(f, "instruction at pc {pc} extends past end of insns")
            }
            OpcodeError::BadPayloadIdent { pc, ident } => {
                write!(f, "bad payload identifier {ident:#06x} at pc {pc}")
            }
        }
    }
}

impl std::error::Error for OpcodeError {}

/// One decoded instruction (or pseudo-instruction payload) in a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction {
    /// Offset in code units from the start of `insns`.
    pub pc: usize,
    /// Low byte of the first code unit; `0x00` for nop and payloads.
    pub opcode: u8,
    /// Length in code units, payloads included.
    pub len: usize,
    /// Payload kind when this is a pseudo-instruction payload.
    pub payload: Option<PayloadKind>,
}

/// Pseudo-instruction payload kinds (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    PackedSwitch,
    SparseSwitch,
    FillArrayData,
}

/// Look up an assigned opcode. `None` for unassigned bytes
/// (0x3e–0x43, 0x73, 0x79, 0x7a, 0xe3–0xf9).
pub fn opcode_info(opcode: u8) -> Option<OpcodeInfo> {
    let (name, format, index_kind) = describe(opcode)?;
    Some(OpcodeInfo {
        opcode,
        name,
        format,
        index_kind,
    })
}

/// Length in code units of the instruction or payload at `pc`.
///
/// Payload lengths follow §4.2 exactly:
/// - packed-switch (`0x0100`): `size * 2 + 4`
/// - sparse-switch (`0x0200`): `size * 4 + 2`
/// - fill-array-data (`0x0300`): `(size * width + 1) / 2 + 4`
///
/// where `size` / `width` are read from the payload header. All
/// arithmetic is checked; an overflowing or overrunning payload is
/// [`OpcodeError::Truncated`], never a wrapped length.
pub fn instruction_len(insns: &[u16], pc: usize) -> Result<usize, OpcodeError> {
    let unit = *insns.get(pc).ok_or(OpcodeError::Truncated { pc })?;
    let opcode = (unit & 0xff) as u8;
    if opcode == 0x00 {
        return payload_len(insns, pc, unit);
    }
    let info = opcode_info(opcode).ok_or(OpcodeError::UnknownOpcode { pc, opcode })?;
    let len = info.format.len_units();
    if pc + len > insns.len() {
        return Err(OpcodeError::Truncated { pc });
    }
    Ok(len)
}

fn payload_len(insns: &[u16], pc: usize, unit: u16) -> Result<usize, OpcodeError> {
    let len = match unit {
        0x0000 => Some(1),
        0x0100 => {
            let size = header_u16(insns, pc, 1)? as usize;
            size.checked_mul(2).and_then(|n| n.checked_add(4))
        }
        0x0200 => {
            let size = header_u16(insns, pc, 1)? as usize;
            size.checked_mul(4).and_then(|n| n.checked_add(2))
        }
        0x0300 => {
            let width = header_u16(insns, pc, 1)? as usize;
            let lo = header_u16(insns, pc, 2)? as usize;
            let hi = header_u16(insns, pc, 3)? as usize;
            let size = lo | (hi << 16);
            size.checked_mul(width)
                .and_then(|n| n.checked_add(1))
                .map(|n| n / 2 + 4)
        }
        ident => return Err(OpcodeError::BadPayloadIdent { pc, ident }),
    };
    let len = len.ok_or(OpcodeError::Truncated { pc })?;
    if pc + len > insns.len() {
        return Err(OpcodeError::Truncated { pc });
    }
    Ok(len)
}

fn header_u16(insns: &[u16], pc: usize, at: usize) -> Result<u16, OpcodeError> {
    insns
        .get(pc + at)
        .copied()
        .ok_or(OpcodeError::Truncated { pc })
}

/// Walk the whole stream, returning every instruction and payload in
/// order. Fails at the first unknown opcode, bad payload identifier,
/// or truncated instruction; payload contents are skipped whole and
/// never decoded as instructions.
pub fn scan(insns: &[u16]) -> Result<Vec<Instruction>, OpcodeError> {
    let mut out = Vec::new();
    let mut pc = 0;
    while pc < insns.len() {
        let len = instruction_len(insns, pc)?;
        let payload = match insns[pc] {
            0x0100 => Some(PayloadKind::PackedSwitch),
            0x0200 => Some(PayloadKind::SparseSwitch),
            0x0300 => Some(PayloadKind::FillArrayData),
            _ => None,
        };
        out.push(Instruction {
            pc,
            opcode: (insns[pc] & 0xff) as u8,
            len,
            payload,
        });
        pc += len;
    }
    Ok(out)
}

/// Index operands of the instruction at `pc`, as `(kind, index)` pairs
/// in stream order. Empty for index-free instructions and payloads.
///
/// The primary index sits in the second code unit for every indexed
/// format (`21c`/`22c`/`35c`/`3rc`/`45cc`/`4rcc`), except
/// `const-string/jumbo` (`31c`), whose 32-bit string index spans code
/// units 2–3. `invoke-polymorphic*` (`45cc`/`4rcc`) carries a second
/// operand, the proto index, in the fourth code unit.
pub fn index_operands(insns: &[u16], pc: usize) -> Result<Vec<(IndexKind, u32)>, OpcodeError> {
    let len = instruction_len(insns, pc)?;
    let opcode = (insns[pc] & 0xff) as u8;
    let Some(info) = opcode_info(opcode) else {
        return Ok(Vec::new()); // nop or payload
    };
    let Some(kind) = info.index_kind else {
        return Ok(Vec::new());
    };
    debug_assert!(len >= 2);
    let mut out = Vec::with_capacity(2);
    if info.format == Format::F31c {
        let lo = insns[pc + 1] as u32;
        let hi = insns[pc + 2] as u32;
        out.push((kind, lo | (hi << 16)));
    } else {
        out.push((kind, insns[pc + 1] as u32));
    }
    if matches!(info.format, Format::F45cc | Format::F4rcc) {
        out.push((IndexKind::Proto, insns[pc + 3] as u32));
    }
    Ok(out)
}

fn describe(op: u8) -> Option<(&'static str, Format, Option<IndexKind>)> {
    use Format::*;
    use IndexKind as K;
    let (name, format, kind): (&'static str, Format, Option<IndexKind>) = match op {
        0x00 => ("nop", F10x, None),
        0x01..=0x0d => (MOVE_NAMES[(op - 0x01) as usize], move_format(op), None),
        0x0e => ("return-void", F10x, None),
        0x0f..=0x11 => (RETURN_NAMES[(op - 0x0f) as usize], F11x, None),
        0x12 => ("const/4", F11n, None),
        0x13 => ("const/16", F21s, None),
        0x14 => ("const", F31i, None),
        0x15 => ("const/high16", F21h, None),
        0x16 => ("const-wide/16", F21s, None),
        0x17 => ("const-wide/32", F31i, None),
        0x18 => ("const-wide", F51l, None),
        0x19 => ("const-wide/high16", F21h, None),
        0x1a => ("const-string", F21c, Some(K::String)),
        0x1b => ("const-string/jumbo", F31c, Some(K::String)),
        0x1c => ("const-class", F21c, Some(K::Type)),
        0x1d => ("monitor-enter", F11x, None),
        0x1e => ("monitor-exit", F11x, None),
        0x1f => ("check-cast", F21c, Some(K::Type)),
        0x20 => ("instance-of", F22c, Some(K::Type)),
        0x21 => ("array-length", F12x, None),
        0x22 => ("new-instance", F21c, Some(K::Type)),
        0x23 => ("new-array", F22c, Some(K::Type)),
        0x24 => ("filled-new-array", F35c, Some(K::Type)),
        0x25 => ("filled-new-array/range", F3rc, Some(K::Type)),
        0x26 => ("fill-array-data", F31t, None),
        0x27 => ("throw", F11x, None),
        0x28 => ("goto", F10t, None),
        0x29 => ("goto/16", F20t, None),
        0x2a => ("goto/32", F30t, None),
        0x2b => ("packed-switch", F31t, None),
        0x2c => ("sparse-switch", F31t, None),
        0x2d..=0x31 => (CMP_NAMES[(op - 0x2d) as usize], F23x, None),
        0x32..=0x37 => (IF_NAMES[(op - 0x32) as usize], F22t, None),
        0x38..=0x3d => (IFZ_NAMES[(op - 0x38) as usize], F21t, None),
        0x44..=0x51 => (ARRAY_NAMES[(op - 0x44) as usize], F23x, None),
        0x52..=0x5f => (IFIELD_NAMES[(op - 0x52) as usize], F22c, Some(K::Field)),
        0x60..=0x6d => (SFIELD_NAMES[(op - 0x60) as usize], F21c, Some(K::Field)),
        0x6e..=0x72 => (INVOKE_NAMES[(op - 0x6e) as usize], F35c, Some(K::Method)),
        0x74..=0x78 => (
            INVOKE_RANGE_NAMES[(op - 0x74) as usize],
            F3rc,
            Some(K::Method),
        ),
        0x7b..=0x8f => (UNARY_NAMES[(op - 0x7b) as usize], F12x, None),
        0x90..=0xaf => (BINOP_NAMES[(op - 0x90) as usize], F23x, None),
        0xb0..=0xcf => (BINOP_2ADDR_NAMES[(op - 0xb0) as usize], F12x, None),
        0xd0..=0xd7 => (LIT16_NAMES[(op - 0xd0) as usize], F22s, None),
        0xd8..=0xe2 => (LIT8_NAMES[(op - 0xd8) as usize], F22b, None),
        0xfa => ("invoke-polymorphic", F45cc, Some(K::Method)),
        0xfb => ("invoke-polymorphic/range", F4rcc, Some(K::Method)),
        0xfc => ("invoke-custom", F35c, Some(K::CallSite)),
        0xfd => ("invoke-custom/range", F3rc, Some(K::CallSite)),
        0xfe => ("const-method-handle", F21c, Some(K::MethodHandle)),
        0xff => ("const-method-type", F21c, Some(K::Proto)),
        _ => return None,
    };
    Some((name, format, kind))
}

fn move_format(op: u8) -> Format {
    // move / move-wide / move-object triples: 12x, 22x, 32x;
    // move-result* and move-exception: 11x.
    match op {
        0x01 | 0x04 | 0x07 => Format::F12x,
        0x02 | 0x05 | 0x08 => Format::F22x,
        0x03 | 0x06 | 0x09 => Format::F32x,
        _ => Format::F11x,
    }
}

const MOVE_NAMES: [&str; 13] = [
    "move",
    "move/from16",
    "move/16",
    "move-wide",
    "move-wide/from16",
    "move-wide/16",
    "move-object",
    "move-object/from16",
    "move-object/16",
    "move-result",
    "move-result-wide",
    "move-result-object",
    "move-exception",
];
const RETURN_NAMES: [&str; 3] = ["return", "return-wide", "return-object"];
const CMP_NAMES: [&str; 5] = [
    "cmpl-float",
    "cmpg-float",
    "cmpl-double",
    "cmpg-double",
    "cmp-long",
];
const IF_NAMES: [&str; 6] = ["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le"];
const IFZ_NAMES: [&str; 6] = ["if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez"];
const ARRAY_NAMES: [&str; 14] = [
    "aget",
    "aget-wide",
    "aget-object",
    "aget-boolean",
    "aget-byte",
    "aget-char",
    "aget-short",
    "aput",
    "aput-wide",
    "aput-object",
    "aput-boolean",
    "aput-byte",
    "aput-char",
    "aput-short",
];
const IFIELD_NAMES: [&str; 14] = [
    "iget",
    "iget-wide",
    "iget-object",
    "iget-boolean",
    "iget-byte",
    "iget-char",
    "iget-short",
    "iput",
    "iput-wide",
    "iput-object",
    "iput-boolean",
    "iput-byte",
    "iput-char",
    "iput-short",
];
const SFIELD_NAMES: [&str; 14] = [
    "sget",
    "sget-wide",
    "sget-object",
    "sget-boolean",
    "sget-byte",
    "sget-char",
    "sget-short",
    "sput",
    "sput-wide",
    "sput-object",
    "sput-boolean",
    "sput-byte",
    "sput-char",
    "sput-short",
];
const INVOKE_NAMES: [&str; 5] = [
    "invoke-virtual",
    "invoke-super",
    "invoke-direct",
    "invoke-static",
    "invoke-interface",
];
const INVOKE_RANGE_NAMES: [&str; 5] = [
    "invoke-virtual/range",
    "invoke-super/range",
    "invoke-direct/range",
    "invoke-static/range",
    "invoke-interface/range",
];
const UNARY_NAMES: [&str; 21] = [
    "neg-int",
    "not-int",
    "neg-long",
    "not-long",
    "neg-float",
    "neg-double",
    "int-to-long",
    "int-to-float",
    "int-to-double",
    "long-to-int",
    "long-to-float",
    "long-to-double",
    "float-to-int",
    "float-to-long",
    "float-to-double",
    "double-to-int",
    "double-to-long",
    "double-to-float",
    "int-to-byte",
    "int-to-char",
    "int-to-short",
];
const BINOP_NAMES: [&str; 32] = [
    "add-int",
    "sub-int",
    "mul-int",
    "div-int",
    "rem-int",
    "and-int",
    "or-int",
    "xor-int",
    "shl-int",
    "shr-int",
    "ushr-int",
    "add-long",
    "sub-long",
    "mul-long",
    "div-long",
    "rem-long",
    "and-long",
    "or-long",
    "xor-long",
    "shl-long",
    "shr-long",
    "ushr-long",
    "add-float",
    "sub-float",
    "mul-float",
    "div-float",
    "rem-float",
    "add-double",
    "sub-double",
    "mul-double",
    "div-double",
    "rem-double",
];
const BINOP_2ADDR_NAMES: [&str; 32] = [
    "add-int/2addr",
    "sub-int/2addr",
    "mul-int/2addr",
    "div-int/2addr",
    "rem-int/2addr",
    "and-int/2addr",
    "or-int/2addr",
    "xor-int/2addr",
    "shl-int/2addr",
    "shr-int/2addr",
    "ushr-int/2addr",
    "add-long/2addr",
    "sub-long/2addr",
    "mul-long/2addr",
    "div-long/2addr",
    "rem-long/2addr",
    "and-long/2addr",
    "or-long/2addr",
    "xor-long/2addr",
    "shl-long/2addr",
    "shr-long/2addr",
    "ushr-long/2addr",
    "add-float/2addr",
    "sub-float/2addr",
    "mul-float/2addr",
    "div-float/2addr",
    "rem-float/2addr",
    "add-double/2addr",
    "sub-double/2addr",
    "mul-double/2addr",
    "div-double/2addr",
    "rem-double/2addr",
];
const LIT16_NAMES: [&str; 8] = [
    "add-int/lit16",
    "rsub-int",
    "mul-int/lit16",
    "div-int/lit16",
    "rem-int/lit16",
    "and-int/lit16",
    "or-int/lit16",
    "xor-int/lit16",
];
const LIT8_NAMES: [&str; 11] = [
    "add-int/lit8",
    "rsub-int/lit8",
    "mul-int/lit8",
    "div-int/lit8",
    "rem-int/lit8",
    "and-int/lit8",
    "or-int/lit8",
    "xor-int/lit8",
    "shl-int/lit8",
    "shr-int/lit8",
    "ushr-int/lit8",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_covers_assigned_opcodes_only() {
        // 256 bytes minus unassigned 0x3e..=0x43 (6), 0x73, 0x79,
        // 0x7a, 0xe3..=0xf9 (23) = 224 assigned opcodes.
        let assigned = (0..=255u8).filter(|&op| opcode_info(op).is_some()).count();
        assert_eq!(assigned, 224);
        for op in [0x3e, 0x43, 0x73, 0x79, 0x7a, 0xe3, 0xf9] {
            assert!(opcode_info(op).is_none(), "{op:#04x} must be unassigned");
        }
        for op in [0x00, 0x3d, 0x44, 0x72, 0x74, 0x7b, 0xe2, 0xfa, 0xff] {
            assert!(opcode_info(op).is_some(), "{op:#04x} must be assigned");
        }
    }

    #[test]
    fn format_lengths_match_leading_digit() {
        // One representative per format, checked against the stream.
        let cases: &[(u8, Format, usize)] = &[
            (0x00, Format::F10x, 1),  // nop
            (0x01, Format::F12x, 1),  // move
            (0x12, Format::F11n, 1),  // const/4
            (0x0f, Format::F11x, 1),  // return
            (0x28, Format::F10t, 1),  // goto
            (0x29, Format::F20t, 2),  // goto/16
            (0x02, Format::F22x, 2),  // move/from16
            (0x38, Format::F21t, 2),  // if-eqz
            (0x13, Format::F21s, 2),  // const/16
            (0x15, Format::F21h, 2),  // const/high16
            (0x1a, Format::F21c, 2),  // const-string
            (0x90, Format::F23x, 2),  // add-int
            (0xd8, Format::F22b, 2),  // add-int/lit8
            (0x32, Format::F22t, 2),  // if-eq
            (0xd0, Format::F22s, 2),  // add-int/lit16
            (0x52, Format::F22c, 2),  // iget
            (0x2a, Format::F30t, 3),  // goto/32
            (0x03, Format::F32x, 3),  // move/16
            (0x14, Format::F31i, 3),  // const
            (0x2b, Format::F31t, 3),  // packed-switch
            (0x1b, Format::F31c, 3),  // const-string/jumbo
            (0x6e, Format::F35c, 3),  // invoke-virtual
            (0x74, Format::F3rc, 3),  // invoke-virtual/range
            (0xfa, Format::F45cc, 4), // invoke-polymorphic
            (0xfb, Format::F4rcc, 4), // invoke-polymorphic/range
            (0x18, Format::F51l, 5),  // const-wide
        ];
        for &(op, format, len) in cases {
            let info = opcode_info(op).unwrap();
            assert_eq!(info.format, format, "opcode {op:#04x}");
            assert_eq!(format.len_units(), len, "opcode {op:#04x}");
            let insns = vec![op as u16; len];
            assert_eq!(instruction_len(&insns, 0), Ok(len), "opcode {op:#04x}");
        }
    }

    #[test]
    fn names_at_range_boundaries() {
        let name = |op: u8| opcode_info(op).unwrap().name;
        assert_eq!(name(0x01), "move");
        assert_eq!(name(0x0d), "move-exception");
        assert_eq!(name(0x2d), "cmpl-float");
        assert_eq!(name(0x31), "cmp-long");
        assert_eq!(name(0x44), "aget");
        assert_eq!(name(0x51), "aput-short");
        assert_eq!(name(0x52), "iget");
        assert_eq!(name(0x60), "sget");
        assert_eq!(name(0x6d), "sput-short");
        assert_eq!(name(0x6e), "invoke-virtual");
        assert_eq!(name(0x72), "invoke-interface");
        assert_eq!(name(0x78), "invoke-interface/range");
        assert_eq!(name(0x7b), "neg-int");
        assert_eq!(name(0x8f), "int-to-short");
        assert_eq!(name(0x90), "add-int");
        assert_eq!(name(0xaf), "rem-double");
        assert_eq!(name(0xb0), "add-int/2addr");
        assert_eq!(name(0xcf), "rem-double/2addr");
        assert_eq!(name(0xd0), "add-int/lit16");
        assert_eq!(name(0xd1), "rsub-int");
        assert_eq!(name(0xd8), "add-int/lit8");
        assert_eq!(name(0xe2), "ushr-int/lit8");
        assert_eq!(name(0xff), "const-method-type");
    }

    #[test]
    fn payload_lengths_follow_spec() {
        // packed-switch: size 2 -> 2*2+4 = 8 units.
        let mut insns = vec![0x0100, 2];
        insns.resize(8, 0x6e6e); // payload bytes must not decode
        assert_eq!(instruction_len(&insns, 0), Ok(8));
        // sparse-switch: size 3 -> 3*4+2 = 14 units.
        let mut insns = vec![0x0200, 3];
        insns.resize(14, 0);
        assert_eq!(instruction_len(&insns, 0), Ok(14));
        // fill-array-data: width 1, size 5 -> (5+1)/2+4 = 7 units.
        let mut insns = vec![0x0300, 1, 5, 0];
        insns.resize(7, 0);
        assert_eq!(instruction_len(&insns, 0), Ok(7));
        // fill-array-data: width 4, size 3 -> (12+1)/2+4 = 10 units.
        let mut insns = vec![0x0300, 4, 3, 0];
        insns.resize(10, 0);
        assert_eq!(instruction_len(&insns, 0), Ok(10));
        // fill-array-data with 32-bit size: width 2, size 0x10000
        // -> (0x20000+1)/2+4 units, header alone is truncated here.
        let insns = vec![0x0300, 2, 0, 1];
        assert_eq!(
            instruction_len(&insns, 0),
            Err(OpcodeError::Truncated { pc: 0 })
        );
    }

    #[test]
    fn scan_skips_payloads_and_lands_exactly() {
        // const/4, packed-switch payload (size 1 -> 6 units), return-void.
        let insns = [0x0012, 0x0100, 1, 0, 0, 0x1234, 0x5678, 0x000e];
        let got = scan(&insns).unwrap();
        assert_eq!(
            got,
            vec![
                Instruction {
                    pc: 0,
                    opcode: 0x12,
                    len: 1,
                    payload: None
                },
                Instruction {
                    pc: 1,
                    opcode: 0x00,
                    len: 6,
                    payload: Some(PayloadKind::PackedSwitch)
                },
                Instruction {
                    pc: 7,
                    opcode: 0x0e,
                    len: 1,
                    payload: None
                },
            ]
        );
        assert_eq!(scan(&[]), Ok(vec![]));
    }

    #[test]
    fn scan_rejects_unknown_truncated_and_bad_payload() {
        assert_eq!(
            scan(&[0x003e]),
            Err(OpcodeError::UnknownOpcode {
                pc: 0,
                opcode: 0x3e
            })
        );
        // const-wide needs 5 units, only 2 present.
        assert_eq!(scan(&[0x0018, 0]), Err(OpcodeError::Truncated { pc: 0 }));
        // packed-switch header claims size 10 but stream ends early.
        assert_eq!(
            scan(&[0x0100, 10, 0, 0]),
            Err(OpcodeError::Truncated { pc: 0 })
        );
        // payload header itself truncated.
        assert_eq!(scan(&[0x0300, 1]), Err(OpcodeError::Truncated { pc: 0 }));
        assert_eq!(
            scan(&[0x0400]),
            Err(OpcodeError::BadPayloadIdent {
                pc: 0,
                ident: 0x0400
            })
        );
        // Error pc points at the offending instruction, not stream start.
        assert_eq!(
            scan(&[0x000e, 0x00e3]),
            Err(OpcodeError::UnknownOpcode {
                pc: 1,
                opcode: 0xe3
            })
        );
    }

    #[test]
    fn support_whitelist_matches_spec() {
        for op in [0x1d, 0x1e, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff] {
            assert!(!opcode_info(op).unwrap().is_supported(), "{op:#04x}");
        }
        for op in [0x00, 0x1a, 0x22, 0x6e, 0x74, 0x90, 0xd8] {
            assert!(opcode_info(op).unwrap().is_supported(), "{op:#04x}");
        }
    }

    #[test]
    fn index_operands_by_format() {
        // const-string 21c: string index in unit 2.
        assert_eq!(
            index_operands(&[0x001a, 42], 0),
            Ok(vec![(IndexKind::String, 42)])
        );
        // const-string/jumbo 31c: 32-bit index across units 2-3.
        assert_eq!(
            index_operands(&[0x001b, 0x0001, 0x0002], 0),
            Ok(vec![(IndexKind::String, 0x0002_0001)])
        );
        // iget 22c field, sget 21c field, new-instance 21c type.
        assert_eq!(
            index_operands(&[0x1052, 7], 0),
            Ok(vec![(IndexKind::Field, 7)])
        );
        assert_eq!(
            index_operands(&[0x0060, 9], 0),
            Ok(vec![(IndexKind::Field, 9)])
        );
        assert_eq!(
            index_operands(&[0x0022, 3], 0),
            Ok(vec![(IndexKind::Type, 3)])
        );
        // invoke-virtual 35c method; invoke-custom 35c call site.
        assert_eq!(
            index_operands(&[0x106e, 11, 0], 0),
            Ok(vec![(IndexKind::Method, 11)])
        );
        assert_eq!(
            index_operands(&[0x00fc, 5, 0], 0),
            Ok(vec![(IndexKind::CallSite, 5)])
        );
        // invoke-polymorphic 45cc: method index + proto index.
        assert_eq!(
            index_operands(&[0x10fa, 11, 0, 13], 0),
            Ok(vec![(IndexKind::Method, 11), (IndexKind::Proto, 13)])
        );
        // const-method-handle / const-method-type.
        assert_eq!(
            index_operands(&[0x00fe, 2], 0),
            Ok(vec![(IndexKind::MethodHandle, 2)])
        );
        assert_eq!(
            index_operands(&[0x00ff, 4], 0),
            Ok(vec![(IndexKind::Proto, 4)])
        );
        // Index-free instruction and payload: empty.
        assert_eq!(index_operands(&[0x0090, 0], 0), Ok(vec![]));
        assert_eq!(index_operands(&[0x0100, 0, 0, 0], 0), Ok(vec![]));
    }
}
