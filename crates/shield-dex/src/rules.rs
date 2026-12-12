//! Pass 1 method eligibility checks (`docs/shield-dex.md` §4.3).
//!
//! This module implements the checks decidable from a single method
//! alone: constructor/clinit, native/abstract (or missing `code_item`),
//! the VMP register limit, and the phase-1 opcode whitelist. The
//! remaining [`SkipReason`] variants need wider context — the target
//! class of an `invoke-super`, CFG pairing for `String` construction
//! and `const/4 0` typing, whole-DEX index capacity, and container
//! features — and are produced by later Pass 1 stages; the enum is
//! complete now so `report.json` reasons stay stable.
//!
//! Rule matching itself (include/exclude patterns, annotations, R8
//! mapping reverse lookup, §4.1) is a later work package.

use crate::model::CodeItem;
use crate::opcode;

/// `ACC_NATIVE` method access flag.
pub const ACC_NATIVE: u32 = 0x0100;
/// `ACC_ABSTRACT` method access flag.
pub const ACC_ABSTRACT: u32 = 0x0400;

/// Maximum `registers_size` the VMP can address: register operands are
/// `u8` and the stub reserves 6 low work slots, so
/// `6 + ins_size <= 246` and `registers_size <= 240` (§4.3).
pub const MAX_REGISTERS: u16 = 240;

/// Why a rule-matched method is skipped instead of virtualized.
/// Variant names match the `skip_reason` strings in `report.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkipReason {
    ConstructorOrClinit,
    NativeOrAbstract,
    RegisterLimitExceeded,
    UnsupportedOpcode,
    InvokeSuperInterfaceDefault,
    StringInitUnpairable,
    AmbiguousZeroType,
    DexIndexOverflow,
    UnsupportedDexFeature,
}

impl SkipReason {
    /// Stable `report.json` spelling (§4.3).
    pub fn as_str(self) -> &'static str {
        match self {
            SkipReason::ConstructorOrClinit => "CONSTRUCTOR_OR_CLINIT",
            SkipReason::NativeOrAbstract => "NATIVE_OR_ABSTRACT",
            SkipReason::RegisterLimitExceeded => "REGISTER_LIMIT_EXCEEDED",
            SkipReason::UnsupportedOpcode => "UNSUPPORTED_OPCODE",
            SkipReason::InvokeSuperInterfaceDefault => "INVOKE_SUPER_INTERFACE_DEFAULT",
            SkipReason::StringInitUnpairable => "STRING_INIT_UNPAIRABLE",
            SkipReason::AmbiguousZeroType => "AMBIGUOUS_ZERO_TYPE",
            SkipReason::DexIndexOverflow => "DEX_INDEX_OVERFLOW",
            SkipReason::UnsupportedDexFeature => "UNSUPPORTED_DEX_FEATURE",
        }
    }
}

/// Check one rule-matched method against the single-method eligibility
/// rules, in §4.3 table order. `Ok(())` means eligible as far as these
/// checks can tell; wider-context checks may still skip it later.
///
/// A malformed instruction stream (unknown opcode, bad payload,
/// truncation) reports [`SkipReason::UnsupportedOpcode`]: bytes that
/// cannot be scanned cannot be virtualized, and §4.3 defines no
/// separate malformed-stream reason.
pub fn check_eligibility(
    method_name: &str,
    access_flags: u32,
    code: Option<&CodeItem>,
) -> Result<(), SkipReason> {
    if method_name == "<init>" || method_name == "<clinit>" {
        return Err(SkipReason::ConstructorOrClinit);
    }
    if access_flags & (ACC_NATIVE | ACC_ABSTRACT) != 0 {
        return Err(SkipReason::NativeOrAbstract);
    }
    let code = code.ok_or(SkipReason::NativeOrAbstract)?;
    if code.registers_size > MAX_REGISTERS {
        return Err(SkipReason::RegisterLimitExceeded);
    }
    let insns = opcode::scan(&code.insns).map_err(|_| SkipReason::UnsupportedOpcode)?;
    for insn in insns {
        if insn.payload.is_some() {
            continue;
        }
        match opcode::opcode_info(insn.opcode) {
            Some(info) if info.is_supported() => {}
            _ => return Err(SkipReason::UnsupportedOpcode),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(registers_size: u16, insns: Vec<u16>) -> CodeItem {
        CodeItem {
            registers_size,
            ins_size: 1,
            outs_size: 0,
            debug_info_off: 0,
            debug_info: None,
            insns,
            tries: Vec::new(),
            handlers: Vec::new(),
        }
    }

    #[test]
    fn eligible_method_passes() {
        // const/4 v0, 0; return-void
        let c = code(2, vec![0x0012, 0x000e]);
        assert_eq!(check_eligibility("run", 0x0001, Some(&c)), Ok(()));
    }

    #[test]
    fn constructor_and_clinit_skip_first() {
        let c = code(2, vec![0x000e]);
        for name in ["<init>", "<clinit>"] {
            assert_eq!(
                check_eligibility(name, ACC_NATIVE, Some(&c)),
                Err(SkipReason::ConstructorOrClinit),
                "{name}"
            );
        }
    }

    #[test]
    fn native_abstract_and_missing_code_skip() {
        let c = code(2, vec![0x000e]);
        assert_eq!(
            check_eligibility("run", ACC_NATIVE, Some(&c)),
            Err(SkipReason::NativeOrAbstract)
        );
        assert_eq!(
            check_eligibility("run", ACC_ABSTRACT, Some(&c)),
            Err(SkipReason::NativeOrAbstract)
        );
        assert_eq!(
            check_eligibility("run", 0, None),
            Err(SkipReason::NativeOrAbstract)
        );
    }

    #[test]
    fn register_limit_boundary() {
        let ok = code(MAX_REGISTERS, vec![0x000e]);
        assert_eq!(check_eligibility("run", 0, Some(&ok)), Ok(()));
        let over = code(MAX_REGISTERS + 1, vec![0x000e]);
        assert_eq!(
            check_eligibility("run", 0, Some(&over)),
            Err(SkipReason::RegisterLimitExceeded)
        );
    }

    #[test]
    fn unsupported_opcodes_skip() {
        // monitor-enter, invoke-custom, const-method-type.
        for insns in [
            vec![0x001d, 0x000e],
            vec![0x00fc, 0, 0, 0x000e],
            vec![0x00ff, 0, 0x000e],
        ] {
            let c = code(2, insns);
            assert_eq!(
                check_eligibility("run", 0, Some(&c)),
                Err(SkipReason::UnsupportedOpcode)
            );
        }
        // Unknown opcode byte: unscannable stream, same reason.
        let c = code(2, vec![0x003e]);
        assert_eq!(
            check_eligibility("run", 0, Some(&c)),
            Err(SkipReason::UnsupportedOpcode)
        );
    }

    #[test]
    fn payload_contents_do_not_trigger_unsupported() {
        // packed-switch payload whose data contains monitor-enter and
        // invoke-custom byte patterns; payload is skipped whole.
        let c = code(2, vec![0x0100, 1, 0, 0, 0x001d, 0x00fc, 0x000e]);
        assert_eq!(check_eligibility("run", 0, Some(&c)), Ok(()));
    }

    #[test]
    fn skip_reason_report_spellings() {
        assert_eq!(
            SkipReason::ConstructorOrClinit.as_str(),
            "CONSTRUCTOR_OR_CLINIT"
        );
        assert_eq!(SkipReason::NativeOrAbstract.as_str(), "NATIVE_OR_ABSTRACT");
        assert_eq!(
            SkipReason::RegisterLimitExceeded.as_str(),
            "REGISTER_LIMIT_EXCEEDED"
        );
        assert_eq!(SkipReason::UnsupportedOpcode.as_str(), "UNSUPPORTED_OPCODE");
        assert_eq!(
            SkipReason::InvokeSuperInterfaceDefault.as_str(),
            "INVOKE_SUPER_INTERFACE_DEFAULT"
        );
        assert_eq!(
            SkipReason::StringInitUnpairable.as_str(),
            "STRING_INIT_UNPAIRABLE"
        );
        assert_eq!(
            SkipReason::AmbiguousZeroType.as_str(),
            "AMBIGUOUS_ZERO_TYPE"
        );
        assert_eq!(SkipReason::DexIndexOverflow.as_str(), "DEX_INDEX_OVERFLOW");
        assert_eq!(
            SkipReason::UnsupportedDexFeature.as_str(),
            "UNSUPPORTED_DEX_FEATURE"
        );
    }
}
