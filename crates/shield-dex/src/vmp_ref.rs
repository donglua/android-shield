//! Host-side reference executor for emitted VMP bytecode.
//!
//! The device interpreter is C++ (`runtime-native`); this Rust
//! executor exists so Dalvik -> IR -> wire equivalence can be
//! regression-tested on the host without JNI. It executes the
//! scalar/control-flow subset of Canonical ISA v1 over the
//! emitted `SEC_VMP_METHODS` bytes (after opcode un-permutation)
//! with Java arithmetic semantics. Object, field, invoke, and
//! array ops return [`RefError::Unsupported`] explicitly; they
//! are not silently approximated.

use std::fmt;

use shield_core::shld::perm::OpcodePermutation;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RefValue {
    Void,
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Null,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefError {
    Unsupported(u8),
    Truncated,
    BadPc(usize),
    BadRegister(u8),
    DivByZero,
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

/// Resolve a pool type index to its descriptor via the
/// `SEC_VMP_POOLS` layout (§7.2), for typed-catch matching.
fn catch_descriptor(pools: &[u8], type_idx: u32) -> Option<String> {
    let type_count = u32_at(pools, 4).ok()? as usize;
    if type_idx as usize >= type_count {
        return None;
    }
    let string_tbl_off = u32_at(pools, 16).ok()? as usize;
    let type_tbl_off = u32_at(pools, 20).ok()? as usize;
    let str_blob_off = u32_at(pools, 40).ok()? as usize;
    let desc_str_idx = u32_at(pools, type_tbl_off + type_idx as usize * 8).ok()? as usize;
    let blob_rel = u32_at(pools, string_tbl_off + desc_str_idx * 8).ok()? as usize;
    let len = u32_at(pools, string_tbl_off + desc_str_idx * 8 + 4).ok()? as usize;
    let bytes = pools.get(str_blob_off + blob_rel..str_blob_off + blob_rel + len)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Execute method `method_id` from an emitted `SEC_VMP_METHODS`
/// section. `args` fill the parameter slots
/// (`registers_size - ins_size ..`) in order, wide values taking
/// one slot here (the following slot is left zero, §5.1).
/// `pools_section` resolves typed catch handlers for the
/// division-by-zero fault (ArithmeticException and supertypes).
pub fn execute(
    methods_section: &[u8],
    pools_section: &[u8],
    perm: &OpcodePermutation,
    method_id: usize,
    args: &[RefValue],
) -> Result<RefValue, RefError> {
    let method_count = u32_at(methods_section, 0)? as usize;
    if method_id >= method_count {
        return Err(RefError::BadSection("method_id out of range"));
    }
    let dir_off = u32_at(methods_section, 4)? as usize;
    let code_blob_off = u32_at(methods_section, 16)? as usize;
    let try_blob_off = u32_at(methods_section, 24)? as usize;
    let meta = dir_off + method_id * 32;
    let code_off = code_blob_off + u32_at(methods_section, meta + 4)? as usize;
    let code_len = u32_at(methods_section, meta + 8)? as usize;
    let try_start = u32_at(methods_section, meta + 12)? as usize;
    let registers = u16_at(methods_section, meta + 20)? as usize;
    let ins = u16_at(methods_section, meta + 22)? as usize;
    let try_count = u16_at(methods_section, meta + 24)? as usize;
    let code = methods_section
        .get(code_off..code_off + code_len)
        .ok_or(RefError::Truncated)?;
    let mut tries = Vec::new();
    for i in 0..try_count {
        let t = try_blob_off + (try_start + i) * 16;
        tries.push((
            u32_at(methods_section, t)? as usize,
            u32_at(methods_section, t + 4)? as usize,
            u32_at(methods_section, t + 8)? as usize,
            u32_at(methods_section, t + 12)?,
        ));
    }

    // Register file as raw 64-bit slots; interpretation is by op.
    let mut regs = vec![0u64; registers.max(1)];
    let mut slot = registers.saturating_sub(ins);
    for arg in args {
        if slot >= regs.len() {
            break;
        }
        regs[slot] = match arg {
            RefValue::I32(v) => *v as i64 as u64,
            RefValue::I64(v) => *v as u64,
            RefValue::F32(v) => v.to_bits() as u64,
            RefValue::F64(v) => v.to_bits(),
            _ => 0,
        };
        slot += if matches!(arg, RefValue::I64(_) | RefValue::F64(_)) {
            2
        } else {
            1
        };
    }
    let get = |regs: &[u64], r: u8| -> Result<u64, RefError> {
        regs.get(r as usize)
            .copied()
            .ok_or(RefError::BadRegister(r))
    };
    let mut pc = 0usize;
    let mut steps = 0u64;
    loop {
        steps += 1;
        if steps > 100_000_000 {
            return Err(RefError::StepLimit);
        }
        let start = pc;
        let wire = *code.get(pc).ok_or(RefError::NoReturn)?;
        let op = perm.decode(wire);
        pc += 1;
        let rd_u8 = |pc: &mut usize| -> Result<u8, RefError> {
            let v = *code.get(*pc).ok_or(RefError::Truncated)?;
            *pc += 1;
            Ok(v)
        };
        let rd_i32 = |code: &[u8], pc: &mut usize| -> Result<i32, RefError> {
            let v = u32_at(code, *pc)? as i32;
            *pc += 4;
            Ok(v)
        };
        // Division by zero routes to handlers covering the
        // faulting instruction whose catch type is catch-all or
        // ArithmeticException/a supertype (resolved via pools).
        macro_rules! fault {
            () => {
                match tries.iter().find(|(s, e, _, catch)| {
                    *s <= start
                        && start < *e
                        && (*catch == u32::MAX
                            || matches!(
                                catch_descriptor(pools_section, *catch).as_deref(),
                                Some(
                                    "Ljava/lang/ArithmeticException;"
                                        | "Ljava/lang/RuntimeException;"
                                        | "Ljava/lang/Exception;"
                                        | "Ljava/lang/Throwable;"
                                )
                            ))
                }) {
                    Some((_, _, handler, _)) => {
                        pc = *handler;
                        continue;
                    }
                    None => return Err(RefError::DivByZero),
                }
            };
        }
        match op {
            0x00 => {}
            0x01..=0x03 => {
                let (dst, src) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                let v = get(&regs, src)?;
                *regs
                    .get_mut(dst as usize)
                    .ok_or(RefError::BadRegister(dst))? = v;
            }
            0x04 => {
                let dst = rd_u8(&mut pc)?;
                let v = rd_i32(code, &mut pc)?;
                *regs
                    .get_mut(dst as usize)
                    .ok_or(RefError::BadRegister(dst))? = v as i64 as u64;
            }
            0x05 => {
                let dst = rd_u8(&mut pc)?;
                let lo = u32_at(code, pc)? as u64;
                let hi = u32_at(code, pc + 4)? as u64;
                pc += 8;
                *regs
                    .get_mut(dst as usize)
                    .ok_or(RefError::BadRegister(dst))? = lo | (hi << 32);
            }
            0x06 => {
                let dst = rd_u8(&mut pc)?;
                *regs
                    .get_mut(dst as usize)
                    .ok_or(RefError::BadRegister(dst))? = 0;
            }
            0x10 => return Ok(RefValue::Void),
            0x11 => return Ok(RefValue::I32(get(&regs, rd_u8(&mut pc)?)? as i32)),
            0x12 => return Ok(RefValue::I64(get(&regs, rd_u8(&mut pc)?)? as i64)),
            0x13 => {
                let _ = rd_u8(&mut pc)?;
                return Ok(RefValue::Null);
            }
            0x14 => {
                let rel = rd_i32(code, &mut pc)?;
                pc = (start as i64 + rel as i64) as usize;
            }
            0x15 | 0x17 => {
                let (lhs, rhs, cond) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                let rel = rd_i32(code, &mut pc)?;
                let (a, b) = (get(&regs, lhs)? as i32, get(&regs, rhs)? as i32);
                if branch(cond, a, b) {
                    pc = (start as i64 + rel as i64) as usize;
                }
            }
            0x16 | 0x18 => {
                let (lhs, cond) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                let rel = rd_i32(code, &mut pc)?;
                if branch(cond, get(&regs, lhs)? as i32, 0) {
                    pc = (start as i64 + rel as i64) as usize;
                }
            }
            0x19 => {
                let src = rd_u8(&mut pc)?;
                let count = u32_at(code, pc)? as usize;
                pc += 4;
                let value = get(&regs, src)? as i32;
                let mut target = None;
                for _ in 0..count {
                    let key = rd_i32(code, &mut pc)?;
                    let rel = rd_i32(code, &mut pc)?;
                    if key == value {
                        target = Some(rel);
                    }
                }
                let default_rel = rd_i32(code, &mut pc)?;
                pc = (start as i64 + target.unwrap_or(default_rel) as i64) as usize;
            }
            0x1a => {
                let _ = rd_u8(&mut pc)?;
                fault!();
            }
            0x1b => {
                let dst = rd_u8(&mut pc)?;
                *regs
                    .get_mut(dst as usize)
                    .ok_or(RefError::BadRegister(dst))? = 0;
            }
            0x20..=0x3f => {
                let (dst, lhs, rhs) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                let (a, b) = (get(&regs, lhs)?, get(&regs, rhs)?);
                match bin(op, a, b) {
                    Some(v) => {
                        *regs
                            .get_mut(dst as usize)
                            .ok_or(RefError::BadRegister(dst))? = v;
                    }
                    None => fault!(),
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
                *regs
                    .get_mut(dst as usize)
                    .ok_or(RefError::BadRegister(dst))? = v as i64 as u64;
            }
            0x41 | 0x42 => {
                let (dst, src, sub) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                let v = unary(op == 0x42, sub, get(&regs, src)?);
                *regs
                    .get_mut(dst as usize)
                    .ok_or(RefError::BadRegister(dst))? = v;
            }
            0x43 => {
                let (dst, reg) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                let imm = rd_i32(code, &mut pc)?;
                let (sub, side) = (rd_u8(&mut pc)?, rd_u8(&mut pc)?);
                let a = get(&regs, reg)? as i32;
                let (l, r) = if side == 1 { (imm, a) } else { (a, imm) };
                match bin_i32(sub, l, r) {
                    Some(v) => {
                        *regs
                            .get_mut(dst as usize)
                            .ok_or(RefError::BadRegister(dst))? = v as i64 as u64;
                    }
                    None => fault!(),
                }
            }
            _ => return Err(RefError::Unsupported(op)),
        }
        if pc > code.len() {
            return Err(RefError::BadPc(pc));
        }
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
}
