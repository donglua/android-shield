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
        {"BRIDGE.CLASS_NAME", std::string(shld::bridge::CLASS_NAME)},
        {"BRIDGE.CLASS_DESCRIPTOR", std::string(shld::bridge::CLASS_DESCRIPTOR)},
        {"BRIDGE.NATIVE_LIBRARY", std::string(shld::bridge::NATIVE_LIBRARY)},
        {"BRIDGE.PAYLOAD_PATH", std::string(shld::bridge::PAYLOAD_PATH)},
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
    };

    if (actual != expected) {
        std::cerr << "Generated constants differ from the Golden file\n";
        return 1;
    }

    std::cout << "Verified " << actual.size() << " protocol constants\n";
    return 0;
}
