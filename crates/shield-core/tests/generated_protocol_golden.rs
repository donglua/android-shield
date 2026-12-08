// Generated from protocol/shld_spec.toml; do not edit by hand.

use shield_core::shld::isa;
use std::collections::BTreeMap;

#[test]
fn generated_constants_match_golden() {
    let expected: BTreeMap<&str, String> = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/golden/isa_v1.txt"
    ))
    .lines()
    .filter(|line| !line.is_empty() && !line.starts_with('#'))
    .map(|line| {
        let (key, value) = line.split_once('=').expect("valid Golden entry");
        (key, value.to_owned())
    })
    .collect();
    let actual: BTreeMap<&str, String> = [
        ("SPEC_VERSION", isa::SPEC_VERSION.to_string()),
        ("CONTAINER.MAGIC", String::from_utf8(isa::container::MAGIC.to_vec()).expect("ASCII magic")),
        ("CONTAINER.FORMAT_VERSION", isa::container::FORMAT_VERSION.to_string()),
        ("CONTAINER.HEADER_SIZE", isa::container::HEADER_SIZE.to_string()),
        ("CONTAINER.SECTION_DIRECTORY_ENTRY_SIZE", isa::container::SECTION_DIRECTORY_ENTRY_SIZE.to_string()),
        ("CRYPTO.ALGORITHM", isa::crypto::ALGORITHM.to_string()),
        ("CRYPTO.ALGORITHM_ID", isa::crypto::ALGORITHM_ID.to_string()),
        ("CRYPTO.NONCE_SIZE", isa::crypto::NONCE_SIZE.to_string()),
        ("CRYPTO.AUTH_TAG_SIZE", isa::crypto::AUTH_TAG_SIZE.to_string()),
        ("SECTION.VMP_ISA", isa::section::VMP_ISA.to_string()),
        ("SECTION.VMP_POOLS", isa::section::VMP_POOLS.to_string()),
        ("SECTION.VMP_METHODS", isa::section::VMP_METHODS.to_string()),
        ("BRIDGE.CLASS_NAME", isa::bridge::CLASS_NAME.to_string()),
        ("BRIDGE.CLASS_DESCRIPTOR", isa::bridge::CLASS_DESCRIPTOR.to_string()),
        ("BRIDGE.NATIVE_LIBRARY", isa::bridge::NATIVE_LIBRARY.to_string()),
        ("BRIDGE.PAYLOAD_PATH", isa::bridge::PAYLOAD_PATH.to_string()),
        ("VALUE_KIND.OBJ", isa::value_kind::OBJ.to_string()),
        ("VALUE_KIND.BOOL", isa::value_kind::BOOL.to_string()),
        ("VALUE_KIND.BYTE", isa::value_kind::BYTE.to_string()),
        ("VALUE_KIND.CHAR", isa::value_kind::CHAR.to_string()),
        ("VALUE_KIND.SHORT", isa::value_kind::SHORT.to_string()),
        ("VALUE_KIND.INT", isa::value_kind::INT.to_string()),
        ("VALUE_KIND.LONG", isa::value_kind::LONG.to_string()),
        ("VALUE_KIND.FLOAT", isa::value_kind::FLOAT.to_string()),
        ("VALUE_KIND.DOUBLE", isa::value_kind::DOUBLE.to_string()),
        ("VALUE_KIND.VOID", isa::value_kind::VOID.to_string()),
        ("BRANCH_CONDITION.EQ", isa::branch_condition::EQ.to_string()),
        ("BRANCH_CONDITION.NE", isa::branch_condition::NE.to_string()),
        ("BRANCH_CONDITION.LT", isa::branch_condition::LT.to_string()),
        ("BRANCH_CONDITION.GE", isa::branch_condition::GE.to_string()),
        ("BRANCH_CONDITION.LE", isa::branch_condition::LE.to_string()),
        ("BRANCH_CONDITION.GT", isa::branch_condition::GT.to_string()),
        ("OPCODES.NOP", isa::opcode::NOP.to_string()),
        ("OPCODES.MOVE_32", isa::opcode::MOVE_32.to_string()),
        ("OPCODES.MOVE_64", isa::opcode::MOVE_64.to_string()),
        ("OPCODES.MOVE_OBJ", isa::opcode::MOVE_OBJ.to_string()),
        ("OPCODES.CONST_32", isa::opcode::CONST_32.to_string()),
        ("OPCODES.CONST_64", isa::opcode::CONST_64.to_string()),
        ("OPCODES.CONST_NULL", isa::opcode::CONST_NULL.to_string()),
        ("OPCODES.CONST_STR", isa::opcode::CONST_STR.to_string()),
        ("OPCODES.CONST_CLASS", isa::opcode::CONST_CLASS.to_string()),
        ("OPCODES.RETURN_VOID", isa::opcode::RETURN_VOID.to_string()),
        ("OPCODES.RETURN_32", isa::opcode::RETURN_32.to_string()),
        ("OPCODES.RETURN_64", isa::opcode::RETURN_64.to_string()),
        ("OPCODES.RETURN_OBJ", isa::opcode::RETURN_OBJ.to_string()),
        ("OPCODES.GOTO", isa::opcode::GOTO.to_string()),
        ("OPCODES.IF_I32", isa::opcode::IF_I32.to_string()),
        ("OPCODES.IF_I32Z", isa::opcode::IF_I32Z.to_string()),
        ("OPCODES.IF_OBJ", isa::opcode::IF_OBJ.to_string()),
        ("OPCODES.IF_OBJZ", isa::opcode::IF_OBJZ.to_string()),
        ("OPCODES.SWITCH", isa::opcode::SWITCH.to_string()),
        ("OPCODES.THROW", isa::opcode::THROW.to_string()),
        ("OPCODES.MOVE_EXC", isa::opcode::MOVE_EXC.to_string()),
        ("OPCODES.ADD_I32", isa::opcode::ADD_I32.to_string()),
        ("OPCODES.SUB_I32", isa::opcode::SUB_I32.to_string()),
        ("OPCODES.MUL_I32", isa::opcode::MUL_I32.to_string()),
    ]
    .into_iter()
    .collect();

    assert_eq!(actual, expected);
}
