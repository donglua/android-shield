#pragma once

#include <cstdint>

namespace shield {

enum class Status : std::uint8_t {
    kOk = 0,
    kInvalidArgument = 1,
    kTruncatedInput = 2,
    kInvalidMagic = 3,
    kUnsupportedVersion = 4,
    kUnsupportedCrypto = 5,
    kMalformedContainer = 6,
    kAuthFailed = 7,
    kInvalidSection = 8,
    kInvalidMethod = 9,
    kInvalidOpcode = 10,
    kRegisterOutOfBounds = 11,
    kPcOutOfBounds = 12,
    kStepLimitExceeded = 13,
    kMissingReturn = 14,
    kJniException = 15,
    kArithmeticFault = 16,
    kUnsupported = 17,
};

inline const char* status_to_string(Status status) noexcept {
    switch (status) {
        case Status::kOk:
            return "ok";
        case Status::kInvalidArgument:
            return "invalid argument";
        case Status::kTruncatedInput:
            return "truncated input";
        case Status::kInvalidMagic:
            return "invalid SHLD magic";
        case Status::kUnsupportedVersion:
            return "unsupported SHLD version";
        case Status::kUnsupportedCrypto:
            return "unsupported crypto algorithm";
        case Status::kMalformedContainer:
            return "malformed SHLD container";
        case Status::kAuthFailed:
            return "ChaCha20-Poly1305 authentication failed";
        case Status::kInvalidSection:
            return "invalid VMP section";
        case Status::kInvalidMethod:
            return "invalid VMP method id";
        case Status::kInvalidOpcode:
            return "invalid VMP opcode or condition";
        case Status::kRegisterOutOfBounds:
            return "virtual register index out of bounds";
        case Status::kPcOutOfBounds:
            return "program counter or jump target out of bounds";
        case Status::kStepLimitExceeded:
            return "interpreter step limit exceeded";
        case Status::kMissingReturn:
            return "bytecode ended without return instruction";
        case Status::kJniException:
            return "pending JNI exception";
        case Status::kArithmeticFault:
            return "integer division by zero";
        case Status::kUnsupported:
            return "unsupported opcode or operation";
    }
    return "unknown status";
}

}  // namespace shield
