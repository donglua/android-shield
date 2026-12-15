#pragma once

#include <cstddef>
#include <cstdint>

#include <jni.h>
#include <shield/container/shld_container.hpp>
#include <shield/status.hpp>
#include <shld_isa.h>

namespace shield {

struct VReg {
    std::uint64_t raw = 0;
    std::uint8_t kind = shld::value_kind::INT;
    bool is_ref = false;
    jobject ref_handle = nullptr;
    std::uint32_t alias_id = 0;
    // Index into the frame RefSlot table owning ref_handle, or
    // 0xFFFF for scalars, null, and uninitialized-String slots.
    // MOVE_OBJ shares the source slot (pin_count++) instead of
    // minting a JNI local reference per move.
    std::uint16_t ref_slot = 0xFFFFu;

    std::int32_t as_i32() const noexcept {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(raw & 0xffffffffull));
    }

    std::uint32_t as_u32() const noexcept {
        return static_cast<std::uint32_t>(raw & 0xffffffffull);
    }

    void set_i32(std::int32_t value) noexcept {
        raw = static_cast<std::uint64_t>(static_cast<std::uint32_t>(value));
        kind = shld::value_kind::INT;
        is_ref = false;
        ref_handle = nullptr;
        alias_id = 0;
        ref_slot = 0xFFFFu;
    }

    void set_u32(std::uint32_t value) noexcept {
        raw = static_cast<std::uint64_t>(value);
        kind = shld::value_kind::INT;
        is_ref = false;
        ref_handle = nullptr;
        alias_id = 0;
        ref_slot = 0xFFFFu;
    }

    void set_ref(jobject handle, std::uint32_t alias = 0,
                 std::uint16_t slot = 0xFFFFu) noexcept {
        raw = 0;
        kind = shld::value_kind::OBJ;
        is_ref = true;
        ref_handle = handle;
        alias_id = alias;
        ref_slot = slot;
    }

    std::int64_t as_i64() const noexcept { return static_cast<std::int64_t>(raw); }

    void set_raw(std::uint64_t value, std::uint8_t value_kind) noexcept {
        raw = value;
        kind = value_kind;
        is_ref = false;
        ref_handle = nullptr;
        alias_id = 0;
        ref_slot = 0xFFFFu;
    }
};

// Maximum active VMP frames per thread, across both direct
// nesting and VMP -> Java -> VMP re-entry. The frame that would
// exceed the limit raises java/lang/StackOverflowError instead
// of exhausting the native thread stack.
inline constexpr std::uint32_t kMaxVmpCallDepth = 128;

struct ExecuteResult {
    Status status = Status::kOk;
    std::uint8_t ret_kind = shld::value_kind::VOID;
    std::int32_t i32_value = 0;
    // Wide scalar return bits (long / double / float in low 32 bits).
    std::uint64_t i64_value = 0;
    // Object return: a JNI local reference owned by the caller,
    // who must DeleteLocalRef it. Null for null / non-object returns.
    jobject obj_value = nullptr;
    // Uncaught exception from a nested VMP -> VMP frame: an
    // owned local reference the parent frame routes through its
    // own try table instead of round-tripping env->Throw().
    // Null for outermost frames, which throw to Java directly.
    jthrowable unhandled_exception = nullptr;
    std::size_t steps_executed = 0;
    // Fault diagnostics for kInvalidOpcode and friends: canonical
    // opcode and VMP pc of the faulting instruction, plus the
    // method id. fault_opcode is -1 when no instruction faulted.
    // Carries no payload bytes beyond the opcode number itself.
    std::int32_t fault_opcode = -1;
    std::size_t fault_pc = 0;
    std::uint32_t fault_method_id = 0;
    // For kRegisterOutOfBounds: the offending register index and
    // the frame register-file size. fault_register is -1 otherwise.
    std::int32_t fault_register = -1;
    std::size_t fault_frame_size = 0;
};

// Native runtime ABI marker. Embedded in libshield.so and in
// fault messages so a stale prebuilt library (payload emitted by
// a newer host tool than the injected native runtime) is
// identifiable from the crash text alone; protect refuses to
// inject a libshield.so without this marker.
inline constexpr const char* kNativeAbiMarker = "shield-native-abi-10";

class VmpInterpreter final {
public:
    // Anti-runaway guard, not a work budget: legitimate methods
    // (hashing, text measurement, image loops) routinely execute
    // well over a million instructions, so the default sits two
    // orders of magnitude above that. A truly stuck loop still
    // faults instead of spinning forever.
    static constexpr std::size_t kDefaultMaxSteps = 1000000000;

    VmpInterpreter() noexcept = default;

    Status execute(const container::VmpProgram& program,
                   std::uint32_t method_id,
                   const std::int32_t* args,
                   std::size_t arg_count,
                   ExecuteResult& result,
                   JNIEnv* env = nullptr,
                   std::size_t max_steps = kDefaultMaxSteps) const noexcept;

    Status execute_jni(JNIEnv* env,
                       const container::VmpProgram& program,
                       std::uint32_t method_id,
                       jobject thiz,
                       jobjectArray args,
                       ExecuteResult& result,
                       std::size_t max_steps = kDefaultMaxSteps) const noexcept;

    // Unboxed register entry (exec0*/execFast*): up to four scalar
    // slots (raw bit patterns, one per scalar parameter in
    // declaration order; float bits in the low 32 bits) and up to
    // two borrowed reference slots. Scalar parameters are
    // normalized to their declared kind on entry and the scalar
    // return in ExecuteResult::i64_value is normalized to the
    // declared return kind (boolean 0/1, byte/short sign-extended,
    // char zero-extended, float bits in the low 32 bits), so the
    // stub only re-narrows. Fails closed with kInvalidArgument
    // when the method needs more slots than this entry carries.
    Status execute_jni_fast(JNIEnv* env,
                            const container::VmpProgram& program,
                            std::uint32_t method_id,
                            jobject thiz,
                            const std::uint64_t* scalars,
                            jobject r0,
                            jobject r1,
                            ExecuteResult& result,
                            std::size_t max_steps = kDefaultMaxSteps) const noexcept;

    // Unboxed array entry (execArr*): scalar slots arrive in a
    // long[] (one bulk GetLongArrayRegion copy; null when the
    // method has no scalar parameters) and reference slots in an
    // Object[] (null when it has no reference parameters). Same
    // normalization contract as execute_jni_fast.
    Status execute_jni_arrays(JNIEnv* env,
                              const container::VmpProgram& program,
                              std::uint32_t method_id,
                              jobject thiz,
                              jlongArray scalars,
                              jobjectArray refs,
                              ExecuteResult& result,
                              std::size_t max_steps = kDefaultMaxSteps) const noexcept;
};

}  // namespace shield
