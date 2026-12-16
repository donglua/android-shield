// Generated from protocol/shld_spec.toml; do not edit by hand.

#include <shld_isa.h>

#include <fstream>
#include <iostream>
#include <map>
#include <string>

int main() {
    std::ifstream input(SHLD_PROTOCOL_GOLDEN_FILE);
    if (!input) {
        std::cerr << "Cannot open Golden file: " << SHLD_PROTOCOL_GOLDEN_FILE << '\n';
        return 1;
    }

    std::map<std::string, std::string> expected;
    std::string line;
    while (std::getline(input, line)) {
        if (line.empty() || line.front() == '#') {
            continue;
        }
        const auto separator = line.find('=');
        if (separator == std::string::npos) {
            std::cerr << "Invalid Golden entry: " << line << '\n';
            return 1;
        }
        expected.emplace(line.substr(0, separator), line.substr(separator + 1));
    }

    const std::map<std::string, std::string> actual{
        {"SPEC_VERSION", std::to_string(shld::SPEC_VERSION)},
        {"CONTAINER.MAGIC", std::string(shld::container::MAGIC.data(), shld::container::MAGIC.size())},
        {"CONTAINER.FORMAT_VERSION", std::to_string(shld::container::FORMAT_VERSION)},
        {"CONTAINER.HEADER_SIZE", std::to_string(shld::container::HEADER_SIZE)},
        {"CONTAINER.SECTION_DIRECTORY_ENTRY_SIZE", std::to_string(shld::container::SECTION_DIRECTORY_ENTRY_SIZE)},
        {"CRYPTO.ALGORITHM", std::string(shld::crypto::ALGORITHM)},
        {"CRYPTO.ALGORITHM_ID", std::to_string(shld::crypto::ALGORITHM_ID)},
        {"CRYPTO.NONCE_SIZE", std::to_string(shld::crypto::NONCE_SIZE)},
        {"CRYPTO.AUTH_TAG_SIZE", std::to_string(shld::crypto::AUTH_TAG_SIZE)},
        {"SECTION.VMP_ISA", std::to_string(shld::section::VMP_ISA)},
        {"SECTION.VMP_POOLS", std::to_string(shld::section::VMP_POOLS)},
        {"SECTION.VMP_METHODS", std::to_string(shld::section::VMP_METHODS)},
        {"SECTION.VMP_DISPATCH", std::to_string(shld::section::VMP_DISPATCH)},
        {"SECTION.DEX_ENCRYPTED", std::to_string(shld::section::DEX_ENCRYPTED)},
        {"BRIDGE.CLASS_NAME", std::string(shld::bridge::CLASS_NAME)},
        {"BRIDGE.CLASS_DESCRIPTOR", std::string(shld::bridge::CLASS_DESCRIPTOR)},
        {"BRIDGE.NATIVE_LIBRARY", std::string(shld::bridge::NATIVE_LIBRARY)},
        {"BRIDGE.PAYLOAD_PATH", std::string(shld::bridge::PAYLOAD_PATH)},
        {"BRIDGE.PROVIDER_CLASS_NAME", std::string(shld::bridge::PROVIDER_CLASS_NAME)},
        {"BRIDGE.PROVIDER_CLASS_DESCRIPTOR", std::string(shld::bridge::PROVIDER_CLASS_DESCRIPTOR)},
        {"BRIDGE.STUB_APPLICATION_CLASS_NAME", std::string(shld::bridge::STUB_APPLICATION_CLASS_NAME)},
        {"BRIDGE.STUB_APPLICATION_CLASS_DESCRIPTOR", std::string(shld::bridge::STUB_APPLICATION_CLASS_DESCRIPTOR)},
        {"BRIDGE.STUB_FACTORY_CLASS_NAME", std::string(shld::bridge::STUB_FACTORY_CLASS_NAME)},
        {"BRIDGE.STUB_FACTORY_CLASS_DESCRIPTOR", std::string(shld::bridge::STUB_FACTORY_CLASS_DESCRIPTOR)},
        {"BRIDGE.META_ORIGINAL_APPLICATION", std::string(shld::bridge::META_ORIGINAL_APPLICATION)},
        {"BRIDGE.META_ORIGINAL_FACTORY", std::string(shld::bridge::META_ORIGINAL_FACTORY)},
        {"VALUE_KIND.OBJ", std::to_string(shld::value_kind::OBJ)},
        {"VALUE_KIND.BOOL", std::to_string(shld::value_kind::BOOL)},
        {"VALUE_KIND.BYTE", std::to_string(shld::value_kind::BYTE)},
        {"VALUE_KIND.CHAR", std::to_string(shld::value_kind::CHAR)},
        {"VALUE_KIND.SHORT", std::to_string(shld::value_kind::SHORT)},
        {"VALUE_KIND.INT", std::to_string(shld::value_kind::INT)},
        {"VALUE_KIND.LONG", std::to_string(shld::value_kind::LONG)},
        {"VALUE_KIND.FLOAT", std::to_string(shld::value_kind::FLOAT)},
        {"VALUE_KIND.DOUBLE", std::to_string(shld::value_kind::DOUBLE)},
        {"VALUE_KIND.VOID", std::to_string(shld::value_kind::VOID)},
        {"BRANCH_CONDITION.EQ", std::to_string(shld::branch_condition::EQ)},
        {"BRANCH_CONDITION.NE", std::to_string(shld::branch_condition::NE)},
        {"BRANCH_CONDITION.LT", std::to_string(shld::branch_condition::LT)},
        {"BRANCH_CONDITION.GE", std::to_string(shld::branch_condition::GE)},
        {"BRANCH_CONDITION.LE", std::to_string(shld::branch_condition::LE)},
        {"BRANCH_CONDITION.GT", std::to_string(shld::branch_condition::GT)},
        {"BIN_OP.ADD", std::to_string(shld::bin_op::ADD)},
        {"BIN_OP.SUB", std::to_string(shld::bin_op::SUB)},
        {"BIN_OP.MUL", std::to_string(shld::bin_op::MUL)},
        {"BIN_OP.DIV", std::to_string(shld::bin_op::DIV)},
        {"BIN_OP.REM", std::to_string(shld::bin_op::REM)},
        {"BIN_OP.AND", std::to_string(shld::bin_op::AND)},
        {"BIN_OP.OR", std::to_string(shld::bin_op::OR)},
        {"BIN_OP.XOR", std::to_string(shld::bin_op::XOR)},
        {"BIN_OP.SHL", std::to_string(shld::bin_op::SHL)},
        {"BIN_OP.SHR", std::to_string(shld::bin_op::SHR)},
        {"BIN_OP.USHR", std::to_string(shld::bin_op::USHR)},
        {"CMP_KIND.FLOAT_LT", std::to_string(shld::cmp_kind::FLOAT_LT)},
        {"CMP_KIND.FLOAT_GT", std::to_string(shld::cmp_kind::FLOAT_GT)},
        {"CMP_KIND.DOUBLE_LT", std::to_string(shld::cmp_kind::DOUBLE_LT)},
        {"CMP_KIND.DOUBLE_GT", std::to_string(shld::cmp_kind::DOUBLE_GT)},
        {"CMP_KIND.LONG", std::to_string(shld::cmp_kind::LONG)},
        {"UNARY_OP.NEG_INT", std::to_string(shld::unary_op::NEG_INT)},
        {"UNARY_OP.NOT_INT", std::to_string(shld::unary_op::NOT_INT)},
        {"UNARY_OP.NEG_LONG", std::to_string(shld::unary_op::NEG_LONG)},
        {"UNARY_OP.NOT_LONG", std::to_string(shld::unary_op::NOT_LONG)},
        {"UNARY_OP.NEG_FLOAT", std::to_string(shld::unary_op::NEG_FLOAT)},
        {"UNARY_OP.NEG_DOUBLE", std::to_string(shld::unary_op::NEG_DOUBLE)},
        {"CAST_OP.INT_TO_LONG", std::to_string(shld::cast_op::INT_TO_LONG)},
        {"CAST_OP.INT_TO_FLOAT", std::to_string(shld::cast_op::INT_TO_FLOAT)},
        {"CAST_OP.INT_TO_DOUBLE", std::to_string(shld::cast_op::INT_TO_DOUBLE)},
        {"CAST_OP.LONG_TO_INT", std::to_string(shld::cast_op::LONG_TO_INT)},
        {"CAST_OP.LONG_TO_FLOAT", std::to_string(shld::cast_op::LONG_TO_FLOAT)},
        {"CAST_OP.LONG_TO_DOUBLE", std::to_string(shld::cast_op::LONG_TO_DOUBLE)},
        {"CAST_OP.FLOAT_TO_INT", std::to_string(shld::cast_op::FLOAT_TO_INT)},
        {"CAST_OP.FLOAT_TO_LONG", std::to_string(shld::cast_op::FLOAT_TO_LONG)},
        {"CAST_OP.FLOAT_TO_DOUBLE", std::to_string(shld::cast_op::FLOAT_TO_DOUBLE)},
        {"CAST_OP.DOUBLE_TO_INT", std::to_string(shld::cast_op::DOUBLE_TO_INT)},
        {"CAST_OP.DOUBLE_TO_LONG", std::to_string(shld::cast_op::DOUBLE_TO_LONG)},
        {"CAST_OP.DOUBLE_TO_FLOAT", std::to_string(shld::cast_op::DOUBLE_TO_FLOAT)},
        {"CAST_OP.INT_TO_BYTE", std::to_string(shld::cast_op::INT_TO_BYTE)},
        {"CAST_OP.INT_TO_CHAR", std::to_string(shld::cast_op::INT_TO_CHAR)},
        {"CAST_OP.INT_TO_SHORT", std::to_string(shld::cast_op::INT_TO_SHORT)},
        {"OPCODES.NOP", std::to_string(shld::opcode::NOP)},
        {"OPCODES.MOVE_32", std::to_string(shld::opcode::MOVE_32)},
        {"OPCODES.MOVE_64", std::to_string(shld::opcode::MOVE_64)},
        {"OPCODES.MOVE_OBJ", std::to_string(shld::opcode::MOVE_OBJ)},
        {"OPCODES.CONST_32", std::to_string(shld::opcode::CONST_32)},
        {"OPCODES.CONST_64", std::to_string(shld::opcode::CONST_64)},
        {"OPCODES.CONST_NULL", std::to_string(shld::opcode::CONST_NULL)},
        {"OPCODES.CONST_STR", std::to_string(shld::opcode::CONST_STR)},
        {"OPCODES.CONST_CLASS", std::to_string(shld::opcode::CONST_CLASS)},
        {"OPCODES.RETURN_VOID", std::to_string(shld::opcode::RETURN_VOID)},
        {"OPCODES.RETURN_32", std::to_string(shld::opcode::RETURN_32)},
        {"OPCODES.RETURN_64", std::to_string(shld::opcode::RETURN_64)},
        {"OPCODES.RETURN_OBJ", std::to_string(shld::opcode::RETURN_OBJ)},
        {"OPCODES.GOTO", std::to_string(shld::opcode::GOTO)},
        {"OPCODES.IF_I32", std::to_string(shld::opcode::IF_I32)},
        {"OPCODES.IF_I32Z", std::to_string(shld::opcode::IF_I32Z)},
        {"OPCODES.IF_OBJ", std::to_string(shld::opcode::IF_OBJ)},
        {"OPCODES.IF_OBJZ", std::to_string(shld::opcode::IF_OBJZ)},
        {"OPCODES.SWITCH", std::to_string(shld::opcode::SWITCH)},
        {"OPCODES.THROW", std::to_string(shld::opcode::THROW)},
        {"OPCODES.MOVE_EXC", std::to_string(shld::opcode::MOVE_EXC)},
        {"OPCODES.ADD_I32", std::to_string(shld::opcode::ADD_I32)},
        {"OPCODES.SUB_I32", std::to_string(shld::opcode::SUB_I32)},
        {"OPCODES.MUL_I32", std::to_string(shld::opcode::MUL_I32)},
        {"OPCODES.DIV_I32", std::to_string(shld::opcode::DIV_I32)},
        {"OPCODES.REM_I32", std::to_string(shld::opcode::REM_I32)},
        {"OPCODES.AND_I32", std::to_string(shld::opcode::AND_I32)},
        {"OPCODES.OR_I32", std::to_string(shld::opcode::OR_I32)},
        {"OPCODES.XOR_I32", std::to_string(shld::opcode::XOR_I32)},
        {"OPCODES.SHL_I32", std::to_string(shld::opcode::SHL_I32)},
        {"OPCODES.SHR_I32", std::to_string(shld::opcode::SHR_I32)},
        {"OPCODES.USHR_I32", std::to_string(shld::opcode::USHR_I32)},
        {"OPCODES.ADD_I64", std::to_string(shld::opcode::ADD_I64)},
        {"OPCODES.SUB_I64", std::to_string(shld::opcode::SUB_I64)},
        {"OPCODES.MUL_I64", std::to_string(shld::opcode::MUL_I64)},
        {"OPCODES.DIV_I64", std::to_string(shld::opcode::DIV_I64)},
        {"OPCODES.REM_I64", std::to_string(shld::opcode::REM_I64)},
        {"OPCODES.AND_I64", std::to_string(shld::opcode::AND_I64)},
        {"OPCODES.OR_I64", std::to_string(shld::opcode::OR_I64)},
        {"OPCODES.XOR_I64", std::to_string(shld::opcode::XOR_I64)},
        {"OPCODES.SHL_I64", std::to_string(shld::opcode::SHL_I64)},
        {"OPCODES.SHR_I64", std::to_string(shld::opcode::SHR_I64)},
        {"OPCODES.USHR_I64", std::to_string(shld::opcode::USHR_I64)},
        {"OPCODES.ADD_F32", std::to_string(shld::opcode::ADD_F32)},
        {"OPCODES.SUB_F32", std::to_string(shld::opcode::SUB_F32)},
        {"OPCODES.MUL_F32", std::to_string(shld::opcode::MUL_F32)},
        {"OPCODES.DIV_F32", std::to_string(shld::opcode::DIV_F32)},
        {"OPCODES.REM_F32", std::to_string(shld::opcode::REM_F32)},
        {"OPCODES.ADD_F64", std::to_string(shld::opcode::ADD_F64)},
        {"OPCODES.SUB_F64", std::to_string(shld::opcode::SUB_F64)},
        {"OPCODES.MUL_F64", std::to_string(shld::opcode::MUL_F64)},
        {"OPCODES.DIV_F64", std::to_string(shld::opcode::DIV_F64)},
        {"OPCODES.REM_F64", std::to_string(shld::opcode::REM_F64)},
        {"OPCODES.CMP_WIDE", std::to_string(shld::opcode::CMP_WIDE)},
        {"OPCODES.UNARY_OP", std::to_string(shld::opcode::UNARY_OP)},
        {"OPCODES.CAST_NUM", std::to_string(shld::opcode::CAST_NUM)},
        {"OPCODES.BIN_I32_IMM", std::to_string(shld::opcode::BIN_I32_IMM)},
        {"OPCODES.NEW_INSTANCE", std::to_string(shld::opcode::NEW_INSTANCE)},
        {"OPCODES.NEW_OBJECT", std::to_string(shld::opcode::NEW_OBJECT)},
        {"OPCODES.CHECK_CAST", std::to_string(shld::opcode::CHECK_CAST)},
        {"OPCODES.INSTANCE_OF", std::to_string(shld::opcode::INSTANCE_OF)},
        {"OPCODES.NEW_ARRAY", std::to_string(shld::opcode::NEW_ARRAY)},
        {"OPCODES.ARRAY_LEN", std::to_string(shld::opcode::ARRAY_LEN)},
        {"OPCODES.AGET", std::to_string(shld::opcode::AGET)},
        {"OPCODES.APUT", std::to_string(shld::opcode::APUT)},
        {"OPCODES.FILL_ARRAY", std::to_string(shld::opcode::FILL_ARRAY)},
        {"OPCODES.FILLED_NEW_ARRAY", std::to_string(shld::opcode::FILLED_NEW_ARRAY)},
        {"OPCODES.IGET", std::to_string(shld::opcode::IGET)},
        {"OPCODES.IPUT", std::to_string(shld::opcode::IPUT)},
        {"OPCODES.SGET", std::to_string(shld::opcode::SGET)},
        {"OPCODES.SPUT", std::to_string(shld::opcode::SPUT)},
        {"OPCODES.INVOKE_VIRTUAL", std::to_string(shld::opcode::INVOKE_VIRTUAL)},
        {"OPCODES.INVOKE_DIRECT", std::to_string(shld::opcode::INVOKE_DIRECT)},
        {"OPCODES.INVOKE_STATIC", std::to_string(shld::opcode::INVOKE_STATIC)},
        {"OPCODES.INVOKE_INTERFACE", std::to_string(shld::opcode::INVOKE_INTERFACE)},
        {"OPCODES.INVOKE_SUPER", std::to_string(shld::opcode::INVOKE_SUPER)},
        {"OPCODES.MOVE_RESULT_32", std::to_string(shld::opcode::MOVE_RESULT_32)},
        {"OPCODES.MOVE_RESULT_64", std::to_string(shld::opcode::MOVE_RESULT_64)},
        {"OPCODES.MOVE_RESULT_OBJ", std::to_string(shld::opcode::MOVE_RESULT_OBJ)},
        {"OPCODES.MONITOR_ENTER", std::to_string(shld::opcode::MONITOR_ENTER)},
        {"OPCODES.MONITOR_EXIT", std::to_string(shld::opcode::MONITOR_EXIT)},
    };

    if (actual != expected) {
        std::cerr << "Generated constants differ from the Golden file\n";
        return 1;
    }

    std::cout << "Verified " << actual.size() << " protocol constants\n";
    return 0;
}
