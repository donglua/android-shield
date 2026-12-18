#include <shield/frame_arena.hpp>
#include <shield/resolution_cache.hpp>
#include <shield/runtime_state.hpp>
#include <shield/hot_profiler.hpp>
#include <shield/vmp_interpreter.hpp>

#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace shield {
namespace {

inline std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::int32_t read_i32_le(const std::uint8_t* p) noexcept {
    return static_cast<std::int32_t>(read_u32_le(p));
}

inline std::uint64_t read_u64_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint64_t>(read_u32_le(p)) |
           (static_cast<std::uint64_t>(read_u32_le(p + 4)) << 32);
}

bool eval_branch_condition(std::uint8_t condition,
                           std::int32_t lhs,
                           std::int32_t rhs,
                           bool& taken_out) noexcept {
    switch (condition) {
        case shld::branch_condition::EQ: taken_out = (lhs == rhs); return true;
        case shld::branch_condition::NE: taken_out = (lhs != rhs); return true;
        case shld::branch_condition::LT: taken_out = (lhs < rhs); return true;
        case shld::branch_condition::GE: taken_out = (lhs >= rhs); return true;
        case shld::branch_condition::LE: taken_out = (lhs <= rhs); return true;
        case shld::branch_condition::GT: taken_out = (lhs > rhs); return true;
        default: return false;
    }
}

// Java arithmetic semantics, mirroring the host reference executor
// (crates/shield-dex/src/vmp_ref.rs). None = division by zero.
bool bin_i32(std::uint8_t sub, std::int32_t a, std::int32_t b, std::int32_t& out) noexcept {
    const std::uint32_t ua = static_cast<std::uint32_t>(a);
    const std::uint32_t ub = static_cast<std::uint32_t>(b);
    switch (sub) {
        case shld::bin_op::ADD: out = static_cast<std::int32_t>(ua + ub); return true;
        case shld::bin_op::SUB: out = static_cast<std::int32_t>(ua - ub); return true;
        case shld::bin_op::MUL: out = static_cast<std::int32_t>(ua * ub); return true;
        case shld::bin_op::DIV:
            if (b == 0) return false;
            out = (a == INT32_MIN && b == -1) ? INT32_MIN : a / b;
            return true;
        case shld::bin_op::REM:
            if (b == 0) return false;
            out = (a == INT32_MIN && b == -1) ? 0 : a % b;
            return true;
        case shld::bin_op::AND: out = static_cast<std::int32_t>(ua & ub); return true;
        case shld::bin_op::OR: out = static_cast<std::int32_t>(ua | ub); return true;
        case shld::bin_op::XOR: out = static_cast<std::int32_t>(ua ^ ub); return true;
        case shld::bin_op::SHL: out = static_cast<std::int32_t>(ua << (ub & 31u)); return true;
        case shld::bin_op::SHR: out = a >> (ub & 31u); return true;
        case shld::bin_op::USHR: out = static_cast<std::int32_t>(ua >> (ub & 31u)); return true;
        default: return false;
    }
}

bool bin_i64(std::uint8_t sub, std::int64_t a, std::int64_t b, std::int64_t& out) noexcept {
    const std::uint64_t ua = static_cast<std::uint64_t>(a);
    const std::uint64_t ub = static_cast<std::uint64_t>(b);
    switch (sub) {
        case shld::bin_op::ADD: out = static_cast<std::int64_t>(ua + ub); return true;
        case shld::bin_op::SUB: out = static_cast<std::int64_t>(ua - ub); return true;
        case shld::bin_op::MUL: out = static_cast<std::int64_t>(ua * ub); return true;
        case shld::bin_op::DIV:
            if (b == 0) return false;
            out = (a == INT64_MIN && b == -1) ? INT64_MIN : a / b;
            return true;
        case shld::bin_op::REM:
            if (b == 0) return false;
            out = (a == INT64_MIN && b == -1) ? 0 : a % b;
            return true;
        case shld::bin_op::AND: out = static_cast<std::int64_t>(ua & ub); return true;
        case shld::bin_op::OR: out = static_cast<std::int64_t>(ua | ub); return true;
        case shld::bin_op::XOR: out = static_cast<std::int64_t>(ua ^ ub); return true;
        case shld::bin_op::SHL: out = static_cast<std::int64_t>(ua << (ub & 63u)); return true;
        case shld::bin_op::SHR: out = a >> (ub & 63u); return true;
        case shld::bin_op::USHR: out = static_cast<std::int64_t>(ua >> (ub & 63u)); return true;
        default: return false;
    }
}

float f32_of(std::uint64_t raw) noexcept {
    const std::uint32_t bits = static_cast<std::uint32_t>(raw);
    float v;
    std::memcpy(&v, &bits, sizeof(v));
    return v;
}
double f64_of(std::uint64_t raw) noexcept {
    double v;
    std::memcpy(&v, &raw, sizeof(v));
    return v;
}
std::uint64_t bits_of(float v) noexcept {
    std::uint32_t bits;
    std::memcpy(&bits, &v, sizeof(bits));
    return bits;
}
std::uint64_t bits_of(double v) noexcept {
    std::uint64_t bits;
    std::memcpy(&bits, &v, sizeof(bits));
    return bits;
}

// Java saturating float->integral conversion (NaN -> 0, clamp).
std::int32_t f2i(double v) noexcept {
    if (std::isnan(v)) return 0;
    if (v >= 2147483647.0) return INT32_MAX;
    if (v <= -2147483648.0) return INT32_MIN;
    return static_cast<std::int32_t>(v);
}
std::int64_t f2l(double v) noexcept {
    if (std::isnan(v)) return 0;
    if (v >= 9223372036854775807.0) return INT64_MAX;
    if (v <= -9223372036854775808.0) return INT64_MIN;
    return static_cast<std::int64_t>(v);
}

bool bin_op_full(std::uint8_t op, std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
    if (op >= shld::opcode::ADD_I32 && op <= shld::opcode::USHR_I32) {
        std::int32_t r = 0;
        if (!bin_i32(static_cast<std::uint8_t>(op - shld::opcode::ADD_I32),
                     static_cast<std::int32_t>(a), static_cast<std::int32_t>(b), r)) {
            return false;
        }
        out = static_cast<std::uint64_t>(static_cast<std::int64_t>(r));
        return true;
    }
    if (op >= shld::opcode::ADD_I64 && op <= shld::opcode::USHR_I64) {
        std::int64_t r = 0;
        if (!bin_i64(static_cast<std::uint8_t>(op - shld::opcode::ADD_I64),
                     static_cast<std::int64_t>(a), static_cast<std::int64_t>(b), r)) {
            return false;
        }
        out = static_cast<std::uint64_t>(r);
        return true;
    }
    if (op >= shld::opcode::ADD_F32 && op <= shld::opcode::REM_F32) {
        const float x = f32_of(a);
        const float y = f32_of(b);
        float r = 0;
        switch (op) {
            case shld::opcode::ADD_F32: r = x + y; break;
            case shld::opcode::SUB_F32: r = x - y; break;
            case shld::opcode::MUL_F32: r = x * y; break;
            case shld::opcode::DIV_F32: r = x / y; break;
            default: r = std::fmod(x, y); break;
        }
        out = bits_of(r);
        return true;
    }
    const double x = f64_of(a);
    const double y = f64_of(b);
    double r = 0;
    switch (op) {
        case shld::opcode::ADD_F64: r = x + y; break;
        case shld::opcode::SUB_F64: r = x - y; break;
        case shld::opcode::MUL_F64: r = x * y; break;
        case shld::opcode::DIV_F64: r = x / y; break;
        default: r = std::fmod(x, y); break;
    }
    out = bits_of(r);
    return true;
}

std::int32_t cmp_wide(std::uint8_t kind, std::uint64_t a, std::uint64_t b) noexcept {
    switch (kind) {
        case shld::cmp_kind::FLOAT_LT:
        case shld::cmp_kind::FLOAT_GT: {
            const float x = f32_of(a);
            const float y = f32_of(b);
            if (std::isnan(x) || std::isnan(y)) {
                return kind == shld::cmp_kind::FLOAT_LT ? -1 : 1;
            }
            return x < y ? -1 : (x > y ? 1 : 0);
        }
        case shld::cmp_kind::DOUBLE_LT:
        case shld::cmp_kind::DOUBLE_GT: {
            const double x = f64_of(a);
            const double y = f64_of(b);
            if (std::isnan(x) || std::isnan(y)) {
                return kind == shld::cmp_kind::DOUBLE_LT ? -1 : 1;
            }
            return x < y ? -1 : (x > y ? 1 : 0);
        }
        default: {
            const std::int64_t x = static_cast<std::int64_t>(a);
            const std::int64_t y = static_cast<std::int64_t>(b);
            return x < y ? -1 : (x > y ? 1 : 0);
        }
    }
}

std::uint64_t unary_op_full(bool is_cast, std::uint8_t sub, std::uint64_t a) noexcept {
    if (!is_cast) {
        switch (sub) {
            case shld::unary_op::NEG_INT:
                return static_cast<std::uint64_t>(static_cast<std::int64_t>(
                    static_cast<std::int32_t>(0u - static_cast<std::uint32_t>(a))));
            case shld::unary_op::NOT_INT:
                return static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(~static_cast<std::int32_t>(a)));
            case shld::unary_op::NEG_LONG: return 0ull - a;
            case shld::unary_op::NOT_LONG: return ~a;
            case shld::unary_op::NEG_FLOAT: return bits_of(-f32_of(a));
            default: return bits_of(-f64_of(a));
        }
    }
    switch (sub) {
        case shld::cast_op::INT_TO_LONG:
            return static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int32_t>(a)));
        case shld::cast_op::INT_TO_FLOAT:
            return bits_of(static_cast<float>(static_cast<std::int32_t>(a)));
        case shld::cast_op::INT_TO_DOUBLE:
            return bits_of(static_cast<double>(static_cast<std::int32_t>(a)));
        case shld::cast_op::LONG_TO_INT:
            return static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int32_t>(a)));
        case shld::cast_op::LONG_TO_FLOAT:
            return bits_of(static_cast<float>(static_cast<std::int64_t>(a)));
        case shld::cast_op::LONG_TO_DOUBLE:
            return bits_of(static_cast<double>(static_cast<std::int64_t>(a)));
        case shld::cast_op::FLOAT_TO_INT:
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(f2i(f32_of(a))));
        case shld::cast_op::FLOAT_TO_LONG:
            return static_cast<std::uint64_t>(f2l(f32_of(a)));
        case shld::cast_op::FLOAT_TO_DOUBLE:
            return bits_of(static_cast<double>(f32_of(a)));
        case shld::cast_op::DOUBLE_TO_INT:
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(f2i(f64_of(a))));
        case shld::cast_op::DOUBLE_TO_LONG:
            return static_cast<std::uint64_t>(f2l(f64_of(a)));
        case shld::cast_op::DOUBLE_TO_FLOAT:
            return bits_of(static_cast<float>(f64_of(a)));
        case shld::cast_op::INT_TO_BYTE:
            return static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int8_t>(a)));
        case shld::cast_op::INT_TO_CHAR:
            return static_cast<std::uint64_t>(static_cast<std::uint16_t>(a));
        default:  // INT_TO_SHORT
            return static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int16_t>(a)));
    }
}

// Normalize a raw scalar slot to its declared value kind. The
// stub packs narrow integers sign-extended (char zero-extended)
// and float raw bits sign-extended through int-to-long, so entry
// re-derives the canonical register pattern from the low bits;
// the same normalization on the return channel makes the jlong
// result exact for every scalar return kind before the stub
// re-narrows it.
std::uint64_t normalize_scalar(std::uint64_t raw, std::uint8_t kind) noexcept {
    switch (kind) {
        case shld::value_kind::BOOL:
            return raw & 1u;
        case shld::value_kind::BYTE:
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(
                static_cast<std::int8_t>(raw & 0xffu)));
        case shld::value_kind::CHAR:
            return raw & 0xffffu;
        case shld::value_kind::SHORT:
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(
                static_cast<std::int16_t>(raw & 0xffffu)));
        case shld::value_kind::INT:
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(
                static_cast<std::int32_t>(raw & 0xffffffffull)));
        case shld::value_kind::FLOAT:
            return raw & 0xffffffffull;
        default:  // LONG / DOUBLE carry the full 64-bit pattern.
            return raw;
    }
}

enum class Flow { kContinue, kReturn, kFail };

// Component value_kind of an array descriptor ("[I" -> INT,
// "[Ljava/lang/String;" -> OBJ), or 0xFF when unknown.
std::uint8_t array_component_kind(const char* desc) noexcept {
    if (desc == nullptr || desc[0] != '[' || desc[1] == '\0') {
        return 0xFFu;
    }
    switch (desc[1]) {
        case 'Z': return shld::value_kind::BOOL;
        case 'B': return shld::value_kind::BYTE;
        case 'C': return shld::value_kind::CHAR;
        case 'S': return shld::value_kind::SHORT;
        case 'I': return shld::value_kind::INT;
        case 'J': return shld::value_kind::LONG;
        case 'F': return shld::value_kind::FLOAT;
        case 'D': return shld::value_kind::DOUBLE;
        default: return shld::value_kind::OBJ;
    }
}

// Small-buffer list: inline storage for the common case
// (a handful of held monitors / uninitialized-String aliases),
// heap only on overflow.
template <typename T, std::size_t kInlineCap>
struct InlineList {
    std::array<T, kInlineCap> inline_items{};
    std::vector<T> heap_items;
    std::size_t inline_size = 0;

    std::size_t size() const noexcept {
        return inline_size + heap_items.size();
    }
    bool empty() const noexcept { return size() == 0; }
    T& operator[](std::size_t i) noexcept {
        return i < inline_size ? inline_items[i]
                               : heap_items[i - inline_size];
    }
    const T& operator[](std::size_t i) const noexcept {
        return i < inline_size ? inline_items[i]
                               : heap_items[i - inline_size];
    }
    void push_back(T value) {
        if (inline_size < kInlineCap) {
            inline_items[inline_size++] = value;
        } else {
            heap_items.push_back(value);
        }
    }
    void erase(std::size_t i) {
        if (i < inline_size) {
            for (std::size_t j = i + 1; j < inline_size; ++j) {
                inline_items[j - 1] = inline_items[j];
            }
            --inline_size;
            if (!heap_items.empty()) {
                inline_items[inline_size++] = heap_items.front();
                heap_items.erase(heap_items.begin());
            }
        } else {
            heap_items.erase(heap_items.begin() +
                             static_cast<std::ptrdiff_t>(i - inline_size));
        }
    }
    bool contains(T value) const noexcept {
        for (std::size_t i = 0; i < size(); ++i) {
            if ((*this)[i] == value) return true;
        }
        return false;
    }
    void remove_value(T value) {
        for (std::size_t i = 0; i < size(); ++i) {
            if ((*this)[i] == value) {
                erase(i);
                return;
            }
        }
    }
};

// One VMP stack frame. The register file and the RefSlot table
// are slices of the thread-local VmpFrameArena (no heap
// allocation in steady state, parent slices stay valid across
// nested execution); this struct is only the control block.
// Reference ownership lives in RefSlot pins: registers, the
// pending result, the caught exception, and held monitors each
// hold one pin on a slot, and the JNI local reference is
// deleted exactly when the last pin drops (never for borrowed
// slots). Distinct live slots are bounded by the register
// count plus pending/exception, so registers_size + 8 slots
// always suffice.
struct Frame {
    static constexpr std::uint16_t kNoSlot = 0xFFFFu;
    struct HeldMonitor {
        std::uint16_t slot = kNoSlot;
        jobject owned_ref = nullptr;
    };

    runtime::VmpFrameArena::Checkpoint checkpoint{};
    bool arena_active = false;
    VReg* regs = nullptr;
    std::size_t reg_count = 0;
    runtime::RefSlot* refs = nullptr;
    std::size_t ref_cap = 0;
    std::size_t free_slots = 0;
    std::uint16_t free_head = kNoSlot;
    std::uint16_t bump_next = 0;
    // Pending invoke / filled-new-array result for MOVE_RESULT_*.
    std::uint64_t pending_raw = 0;
    std::uint8_t pending_kind = shld::value_kind::VOID;
    jobject pending_ref = nullptr;
    std::uint16_t pending_slot = kNoSlot;
    bool has_pending = false;
    jobject exc_ref = nullptr;
    std::uint16_t exc_slot = kNoSlot;
    // Held monitors: RefSlot pins on the fast path, or direct
    // local-ref fallback if deep monitor nesting nears ref_cap.
    InlineList<HeldMonitor, 4> monitors;
    InlineList<std::uint32_t, 4> uninit_strings;
    // Set from MethodMeta flags bit 1, or when an uninitialized
    // String slot is created; gates the alias-set lookups.
    bool has_uninit_flow = false;
    std::uint32_t next_alias = 1;

    void init(std::size_t registers_size) noexcept {
        auto& arena = runtime::VmpFrameArena::thread_local_instance();
        checkpoint = arena.checkpoint();
        arena_active = true;
        reg_count = registers_size;
        regs = arena.alloc_regs(registers_size);
        ref_cap = registers_size + 8;
        free_slots = ref_cap;
        refs = arena.alloc_refs(ref_cap);
        // Bump-allocate RefSlots lazily; freed slots recycle via free_head.
        free_head = kNoSlot;
        bump_next = 0;
    }

    // Release every pin and return the arena slices. Idempotent.
    void finish(JNIEnv* env) noexcept {
        if (!arena_active) return;
        for (std::size_t i = monitors.size(); i-- > 0;) {
            const HeldMonitor held_mon = monitors[i];
            jobject held = held_mon.slot != kNoSlot
                               ? refs[held_mon.slot].local_ref
                               : held_mon.owned_ref;
            if (env != nullptr && held != nullptr) {
                env->MonitorExit(held);
            }
            if (held_mon.slot != kNoSlot) {
                unpin(env, held_mon.slot);
            } else if (env != nullptr && held_mon.owned_ref != nullptr) {
                env->DeleteLocalRef(held_mon.owned_ref);
            }
        }
        monitors.inline_size = 0;
        monitors.heap_items.clear();
        unpin(env, pending_slot);
        pending_slot = kNoSlot;
        pending_ref = nullptr;
        unpin(env, exc_slot);
        exc_slot = kNoSlot;
        exc_ref = nullptr;
        for (std::size_t i = 0; i < reg_count; ++i) {
            release_reg(env, regs[i]);
        }
        runtime::VmpFrameArena::thread_local_instance().restore(checkpoint);
        arena_active = false;
        regs = nullptr;
        refs = nullptr;
    }

    ~Frame() {
        // Safety net: Runner::finish normally runs first. If a
        // path ever skipped it, restoring the cursor keeps the
        // arena consistent for outer frames.
        if (arena_active) {
            runtime::VmpFrameArena::thread_local_instance().restore(
                checkpoint);
        }
    }

    std::uint16_t acquire_slot(JNIEnv* env, jobject ref, bool borrowed,
                               std::int32_t array_len = -1,
                               std::uint8_t array_elem_kind = 0xFFu) noexcept {
        if (ref == nullptr) return kNoSlot;
        std::uint16_t slot;
        if (free_head != kNoSlot) {
            slot = free_head;
            const std::int32_t next = refs[slot].array_len;
            free_head = next < 0 ? kNoSlot : static_cast<std::uint16_t>(next);
        } else if (bump_next < ref_cap) {
            slot = bump_next++;
        } else {
            // Unreachable by the slot bound above; fail closed
            // rather than leak or alias another slot.
            if (env != nullptr && !borrowed) env->DeleteLocalRef(ref);
            return kNoSlot;
        }
        runtime::RefSlot& entry = refs[slot];
        --free_slots;
        entry.local_ref = ref;
        entry.pin_count = 1;
        entry.borrowed = borrowed;
        entry.array_elem_kind = array_elem_kind;
        entry.array_len = array_len;
        return slot;
    }

    void pin(std::uint16_t slot) noexcept {
        if (slot != kNoSlot) ++refs[slot].pin_count;
    }

    void unpin(JNIEnv* env, std::uint16_t slot) noexcept {
        if (slot == kNoSlot) return;
        runtime::RefSlot& entry = refs[slot];
        if (entry.pin_count == 0) return;
        if (--entry.pin_count != 0) return;
        if (!entry.borrowed && entry.local_ref != nullptr &&
            env != nullptr) {
            env->DeleteLocalRef(entry.local_ref);
        }
        entry.local_ref = nullptr;
        entry.borrowed = false;
        entry.array_elem_kind = 0xFFu;
        entry.array_len = free_head == kNoSlot
                              ? -1
                              : static_cast<std::int32_t>(free_head);
        free_head = slot;
        ++free_slots;
    }

    // Detach a slot without deleting its reference: ownership
    // of the local reference transfers to the caller (nested
    // exception propagation). The slot returns to the free list.
    void detach_slot(std::uint16_t slot) noexcept {
        if (slot == kNoSlot) return;
        runtime::RefSlot& entry = refs[slot];
        entry.local_ref = nullptr;
        entry.pin_count = 0;
        entry.borrowed = false;
        entry.array_elem_kind = 0xFFu;
        entry.array_len = free_head == kNoSlot
                              ? -1
                              : static_cast<std::int32_t>(free_head);
        free_head = slot;
        ++free_slots;
    }

    void release_reg(JNIEnv* env, VReg& reg) noexcept {
        unpin(env, reg.ref_slot);
        reg.is_ref = false;
        reg.ref_handle = nullptr;
        reg.alias_id = 0;
        reg.ref_slot = kNoSlot;
    }

    // Store an owned local reference (pin transferred to the
    // register), a borrowed one, or null / uninitialized-String
    // alias when ref is nullptr.
    void store_ref(JNIEnv* env, std::uint8_t dst, jobject ref,
                   std::uint32_t alias = 0, bool borrowed = false,
                   std::int32_t array_len = -1,
                   std::uint8_t array_elem_kind = 0xFFu) noexcept {
        release_reg(env, regs[dst]);
        const std::uint16_t slot =
            acquire_slot(env, ref, borrowed, array_len, array_elem_kind);
        regs[dst].set_ref(slot == kNoSlot && ref != nullptr ? nullptr : ref,
                          alias, slot);
    }

    void store_scalar(JNIEnv* env, std::uint8_t dst, std::uint64_t raw,
                      std::uint8_t kind) noexcept {
        release_reg(env, regs[dst]);
        regs[dst].set_raw(raw, kind);
    }
};

// Active VMP frames on this thread, across direct nesting and
// VMP -> Java -> VMP re-entry (Runner RAII increments it).
thread_local std::uint32_t g_vmp_call_depth = 0;

class Runner final {
public:
    Runner(const container::VmpProgram& program,
           const container::MethodMeta& meta,
           Frame& frame,
           JNIEnv* env,
           std::size_t max_steps,
           ExecuteResult& result,
           bool nested = false) noexcept
        : program_(program), meta_(meta), frame_(frame), env_(env),
          max_steps_(max_steps), result_(result), nested_(nested) {
        code_ = program.methods.code_blob.data() + meta.code_off;
        code_len_ = meta.code_len;
        frame_.has_uninit_flow =
            frame_.has_uninit_flow || (meta.flags & 0x0002u) != 0;
        depth_ = ++g_vmp_call_depth;
    }

    ~Runner() {
        frame_.finish(env_);
        --g_vmp_call_depth;
    }

    Status run() noexcept {
        SHIELD_HOT_PROF_SCOPE(
            static_cast<std::uint32_t>(&meta_ - program_.methods.methods.data()),
            result_.steps_executed);
        result_.status = Status::kOk;
        result_.ret_kind = shld::value_kind::VOID;
        result_.i32_value = 0;
        result_.i64_value = 0;
        result_.obj_value = nullptr;
        result_.unhandled_exception = nullptr;
        result_.steps_executed = 0;
        result_.fault_opcode = -1;
        result_.fault_pc = 0;
        result_.fault_register = -1;
        result_.fault_frame_size = frame_.reg_count;
        if (code_len_ == 0) {
            return fail(Status::kMissingReturn);
        }
        pc_ = 0;
        start_pc_ = 0;
        current_op_ = program_.isa.decode(code_[0]);
        refresh_cache_tokens();
        if (depth_ > kMaxVmpCallDepth) {
            // Catchable by an outer try/catch, like a Java
            // StackOverflowError from deep recursion. When this
            // frame's own try table catches it, execution
            // continues at the handler instead of returning.
            const Flow flow = raise("java/lang/StackOverflowError",
                                    Status::kJniException);
            if (flow != Flow::kContinue) {
                return result_.status;
            }
        }
        return meta_.verified ? run_verified() : run_checked();
    }

    Status run_checked() noexcept {
        while (pc_ < code_len_) {
            if (result_.steps_executed >= max_steps_) {
                start_pc_ = pc_;
                current_op_ = program_.isa.decode(code_[pc_]);
                fail_flow(Status::kStepLimitExceeded);
                return result_.status;
            }
            ++result_.steps_executed;
            start_pc_ = pc_;
            const std::uint8_t op = program_.isa.decode(code_[pc_]);
            current_op_ = op;
            const Flow flow = step(op);
            if (flow == Flow::kReturn) {
                return result_.status;
            }
            if (flow == Flow::kFail) {
                return result_.status;
            }
        }
        return fail(Status::kMissingReturn);
    }

    // Unchecked dispatch loop for load-time verified methods.
    // The permuted wire opcode indexes a 256-entry table of
    // handler labels directly (computed goto), so the hot path
    // pays no decode-table lookup, bounds checks, or switch
    // dispatch per instruction; the wire code stays permuted in
    // memory. Scalar/control handlers are inlined here; complex
    // operations (object/array/field/invoke/monitor) delegate
    // to step(), whose cost is dominated by JNI anyway.
    // The dispatch table depends only on the ISA permutation,
    // so it is cached thread-locally keyed by the decode table
    // contents; nested execution of a different program falls
    // back to a heap table rather than mutating the cache under
    // an active outer frame.
    Status run_verified() noexcept {
#if defined(__GNUC__) || defined(__clang__)
        struct WireDispatchCache {
            std::uint64_t program_id = 0;
            std::uint8_t isa[256] = {};
            const void* dispatch[256] = {};
            bool valid = false;
            int users = 0;
        };
        static thread_local WireDispatchCache cache;
        const bool cache_match =
            cache.valid &&
            ((program_.program_id != 0 &&
              cache.program_id == program_.program_id) ||
             std::memcmp(cache.isa, program_.isa.decode_table.data(),
                         256) == 0);
        const bool use_cache = cache_match || cache.users == 0;
        std::unique_ptr<const void*[]> local_dispatch;
        const void** wire_dispatch = nullptr;
        if (use_cache) {
            wire_dispatch = cache.dispatch;
            ++cache.users;
        } else {
            local_dispatch.reset(new const void*[256]);
            wire_dispatch = local_dispatch.get();
        }
        struct CacheGuard {
            WireDispatchCache& cache;
            bool active;
            ~CacheGuard() {
                if (active) --cache.users;
            }
        } guard{cache, use_cache};

        if (!cache_match) {
            using namespace shld::opcode;
            const void* binop_labels[] = {
                &&L_binop_32, &&L_binop_33, &&L_binop_34, &&L_binop_35,
                &&L_binop_36, &&L_binop_37, &&L_binop_38, &&L_binop_39,
                &&L_binop_40, &&L_binop_41, &&L_binop_42, &&L_binop_43,
                &&L_binop_44, &&L_binop_45, &&L_binop_46, &&L_binop_47,
                &&L_binop_48, &&L_binop_49, &&L_binop_50, &&L_binop_51,
                &&L_binop_52, &&L_binop_53, &&L_binop_54, &&L_binop_55,
                &&L_binop_56, &&L_binop_57, &&L_binop_58, &&L_binop_59,
                &&L_binop_60, &&L_binop_61, &&L_binop_62, &&L_binop_63,
            };
            for (int wire = 0; wire < 256; ++wire) {
                const std::uint8_t op =
                    program_.isa.decode_table[wire];
                const void* label = &&L_invalid;
                if (op >= ADD_I32 && op <= REM_F64) {
                    label = binop_labels[op - ADD_I32];
                } else {
                    switch (op) {
                        case NOP: label = &&L_nop; break;
                        case MOVE_32: label = &&L_move_32; break;
                        case MOVE_64: label = &&L_move_64; break;
                        case MOVE_OBJ: label = &&L_move_obj; break;
                        case CONST_32: label = &&L_const_32; break;
                        case CONST_64: label = &&L_const_64; break;
                        case CONST_NULL: label = &&L_const_null; break;
                        case RETURN_VOID: label = &&L_return_void; break;
                        case RETURN_32: label = &&L_return_32; break;
                        case RETURN_64: label = &&L_return_64; break;
                        case RETURN_OBJ: label = &&L_return_obj; break;
                        case GOTO: label = &&L_goto; break;
                        case IF_I32: label = &&L_if_i32; break;
                        case IF_OBJ: label = &&L_if_obj; break;
                        case IF_I32Z: label = &&L_if_i32z; break;
                        case IF_OBJZ: label = &&L_if_objz; break;
                        case SWITCH: label = &&L_switch; break;
                        case THROW: label = &&L_throw; break;
                        case MOVE_EXC: label = &&L_move_exc; break;
                        case CMP_WIDE: label = &&L_cmp_wide; break;
                        case UNARY_OP: label = &&L_unary; break;
                        case CAST_NUM: label = &&L_cast; break;
                        case BIN_I32_IMM: label = &&L_bin_imm; break;
                        case MOVE_RESULT_32: label = &&L_move_result_32; break;
                        case MOVE_RESULT_64: label = &&L_move_result_64; break;
                        case MOVE_RESULT_OBJ: label = &&L_move_result_obj; break;
                        case CONST_STR:
                        case CONST_CLASS:
                        case NEW_INSTANCE:
                        case NEW_OBJECT:
                            label = &&L_slow;
                            break;
                        case CHECK_CAST: label = &&L_check_cast; break;
                        case INSTANCE_OF: label = &&L_instance_of; break;
                        case IGET: label = &&L_iget; break;
                        case IPUT: label = &&L_iput; break;
                        case SGET: label = &&L_sget; break;
                        case SPUT: label = &&L_sput; break;
                        case INVOKE_VIRTUAL: label = &&L_invoke_virtual; break;
                        case INVOKE_DIRECT: label = &&L_invoke_direct; break;
                        case INVOKE_STATIC: label = &&L_invoke_static; break;
                        case INVOKE_INTERFACE: label = &&L_invoke_interface; break;
                        case INVOKE_SUPER: label = &&L_invoke_super; break;
                        case NEW_ARRAY:
                        case ARRAY_LEN:
                        case AGET:
                        case APUT:
                        case FILL_ARRAY:
                        case FILLED_NEW_ARRAY:
                        case MONITOR_ENTER:
                        case MONITOR_EXIT:
                            label = &&L_slow;
                            break;
                        default: label = &&L_invalid; break;
                    }
                }
                wire_dispatch[wire] = label;
            }
            if (use_cache) {
                cache.program_id = program_.program_id;
                std::memcpy(cache.isa,
                            program_.isa.decode_table.data(), 256);
                cache.valid = true;
            }
        }

        const std::uint8_t* c = code_ + pc_;
#define VMP_DISPATCH()                                                     \
    do {                                                                   \
        if (result_.steps_executed >= max_steps_) {                        \
            start_pc_ = pc_;                                               \
            current_op_ = program_.isa.decode(code_[pc_]);                 \
            fail_flow(Status::kStepLimitExceeded);                         \
            return result_.status;                                         \
        }                                                                  \
        ++result_.steps_executed;                                          \
        start_pc_ = pc_;                                                   \
        c = code_ + pc_;                                                   \
        goto* wire_dispatch[code_[pc_]];                                   \
    } while (0)
#define VMP_ROUTE(flow_expr)                                               \
    do {                                                                   \
        const Flow routed = (flow_expr);                                   \
        if (routed == Flow::kContinue) {                                   \
            VMP_DISPATCH();                                                \
        }                                                                  \
        return result_.status;                                             \
    } while (0)

        VMP_DISPATCH();

    L_nop:
        pc_ += 1;
        VMP_DISPATCH();
    L_move_32:
        store_scalar(c[1], frame_.regs[c[2]].raw, shld::value_kind::INT);
        pc_ += 3;
        VMP_DISPATCH();
    L_move_64:
        store_scalar(c[1], frame_.regs[c[2]].raw, shld::value_kind::LONG);
        pc_ += 3;
        VMP_DISPATCH();
    L_move_obj: {
        const VReg& src_reg = frame_.regs[c[2]];
        const std::uint16_t slot = src_reg.ref_slot;
        const jobject ref = src_reg.ref_handle;
        const std::uint32_t alias = src_reg.alias_id;
        frame_.pin(slot);
        frame_.release_reg(env_, frame_.regs[c[1]]);
        frame_.regs[c[1]].set_ref(ref, alias, slot);
        pc_ += 3;
        VMP_DISPATCH();
    }
    L_const_32:
        store_scalar(c[1],
                     static_cast<std::uint64_t>(
                         static_cast<std::int64_t>(read_i32_le(c + 2))),
                     shld::value_kind::INT);
        pc_ += 6;
        VMP_DISPATCH();
    L_const_64:
        store_scalar(c[1], read_u64_le(c + 2), shld::value_kind::LONG);
        pc_ += 10;
        VMP_DISPATCH();
    L_const_null:
        store_ref(c[1], nullptr);
        pc_ += 2;
        VMP_DISPATCH();
    L_return_void:
        result_.status = Status::kOk;
        result_.ret_kind = shld::value_kind::VOID;
        return result_.status;
    L_return_32: {
        const VReg& reg = frame_.regs[c[1]];
        result_.status = Status::kOk;
        result_.ret_kind = shld::value_kind::INT;
        result_.i32_value = reg.as_i32();
        result_.i64_value =
            static_cast<std::uint64_t>(static_cast<std::int64_t>(reg.as_i32()));
        return result_.status;
    }
    L_return_64: {
        const VReg& reg = frame_.regs[c[1]];
        result_.status = Status::kOk;
        result_.ret_kind = shld::value_kind::LONG;
        result_.i64_value = reg.raw;
        result_.i32_value = reg.as_i32();
        return result_.status;
    }
    L_return_obj:
        result_.status = Status::kOk;
        result_.ret_kind = shld::value_kind::OBJ;
        result_.obj_value = take_return_ref(frame_.regs[c[1]]);
        return result_.status;
    L_goto:
        pc_ = start_pc_ + static_cast<std::size_t>(
                              static_cast<std::ptrdiff_t>(read_i32_le(c + 1)));
        VMP_DISPATCH();
    L_if_i32: {
        bool taken = false;
        eval_branch_condition(c[3], frame_.regs[c[1]].as_i32(),
                              frame_.regs[c[2]].as_i32(), taken);
        pc_ = taken ? start_pc_ + static_cast<std::size_t>(
                                      static_cast<std::ptrdiff_t>(
                                          read_i32_le(c + 4)))
                    : pc_ + 8;
        VMP_DISPATCH();
    }
    L_if_obj: {
        jobject a = frame_.regs[c[1]].ref_handle;
        jobject b = frame_.regs[c[2]].ref_handle;
        const bool equal = env_ != nullptr
                               ? env_->IsSameObject(a, b) == JNI_TRUE
                               : a == b;
        bool taken = false;
        eval_branch_condition(c[3], equal ? 0 : 1, 0, taken);
        pc_ = taken ? start_pc_ + static_cast<std::size_t>(
                                      static_cast<std::ptrdiff_t>(
                                          read_i32_le(c + 4)))
                    : pc_ + 8;
        VMP_DISPATCH();
    }
    L_if_i32z: {
        bool taken = false;
        eval_branch_condition(c[2], frame_.regs[c[1]].as_i32(), 0, taken);
        pc_ = taken ? start_pc_ + static_cast<std::size_t>(
                                      static_cast<std::ptrdiff_t>(
                                          read_i32_le(c + 3)))
                    : pc_ + 7;
        VMP_DISPATCH();
    }
    L_if_objz: {
        bool taken = false;
        eval_branch_condition(
            c[2], frame_.regs[c[1]].ref_handle != nullptr ? 1 : 0, 0,
            taken);
        pc_ = taken ? start_pc_ + static_cast<std::size_t>(
                                      static_cast<std::ptrdiff_t>(
                                          read_i32_le(c + 3)))
                    : pc_ + 7;
        VMP_DISPATCH();
    }
    L_switch: {
        const std::uint32_t count = read_u32_le(c + 2);
        const std::int32_t value = frame_.regs[c[1]].as_i32();
        std::int32_t rel =
            read_i32_le(c + 6 + static_cast<std::size_t>(count) * 8);
        std::uint32_t lo = 0;
        std::uint32_t hi = count;
        while (lo < hi) {
            const std::uint32_t mid = lo + (hi - lo) / 2;
            const std::uint8_t* entry =
                c + 6 + static_cast<std::size_t>(mid) * 8;
            const std::int32_t key = read_i32_le(entry);
            if (key == value) {
                rel = read_i32_le(entry + 4);
                break;
            }
            if (key < value) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        pc_ = start_pc_ +
              static_cast<std::size_t>(static_cast<std::ptrdiff_t>(rel));
        VMP_DISPATCH();
    }
    L_throw: {
        current_op_ = shld::opcode::THROW;
        const VReg& reg = frame_.regs[c[1]];
        if (reg.ref_handle == nullptr) {
            VMP_ROUTE(raise("java/lang/NullPointerException",
                            Status::kJniException));
        }
        frame_.pin(reg.ref_slot);
        VMP_ROUTE(route_exception(reg.ref_handle, reg.ref_slot,
                                  Status::kJniException));
    }
    L_move_exc: {
        jobject exc = frame_.exc_ref;
        const std::uint16_t slot = frame_.exc_slot;
        frame_.exc_ref = nullptr;
        frame_.exc_slot = Frame::kNoSlot;
        frame_.release_reg(env_, frame_.regs[c[1]]);
        frame_.regs[c[1]].set_ref(exc, 0, slot);
        pc_ += 2;
        VMP_DISPATCH();
    }
    L_cmp_wide:
        store_scalar(
            c[1],
            static_cast<std::uint64_t>(static_cast<std::int64_t>(
                cmp_wide(c[4], frame_.regs[c[2]].raw,
                         frame_.regs[c[3]].raw))),
            shld::value_kind::INT);
        pc_ += 5;
        VMP_DISPATCH();
    L_unary:
        store_scalar(c[1],
                     unary_op_full(false, c[3], frame_.regs[c[2]].raw),
                     shld::value_kind::LONG);
        pc_ += 4;
        VMP_DISPATCH();
    L_cast:
        store_scalar(c[1],
                     unary_op_full(true, c[3], frame_.regs[c[2]].raw),
                     shld::value_kind::LONG);
        pc_ += 4;
        VMP_DISPATCH();
    L_bin_imm: {
        current_op_ = shld::opcode::BIN_I32_IMM;
        const std::int32_t imm = read_i32_le(c + 3);
        const std::int32_t a = frame_.regs[c[2]].as_i32();
        const std::int32_t lhs = c[8] == 1 ? imm : a;
        const std::int32_t rhs = c[8] == 1 ? a : imm;
        std::int32_t r = 0;
        if (!bin_i32(c[7], lhs, rhs, r)) {
            VMP_ROUTE(raise("java/lang/ArithmeticException",
                            Status::kArithmeticFault, "/ by zero"));
        }
        store_scalar(c[1],
                     static_cast<std::uint64_t>(
                         static_cast<std::int64_t>(r)),
                     shld::value_kind::INT);
        pc_ += 9;
        VMP_DISPATCH();
    }
    L_move_result_32:
    L_move_result_64: {
        if (!frame_.has_pending) {
            current_op_ = program_.isa.decode(code_[pc_]);
            fail_flow(Status::kInvalidOpcode);
            return result_.status;
        }
        store_scalar(c[1], frame_.pending_raw, frame_.pending_kind);
        frame_.has_pending = false;
        pc_ += 2;
        VMP_DISPATCH();
    }
    L_move_result_obj: {
        if (!frame_.has_pending) {
            current_op_ = shld::opcode::MOVE_RESULT_OBJ;
            fail_flow(Status::kInvalidOpcode);
            return result_.status;
        }
        jobject ref = frame_.pending_ref;
        const std::uint16_t slot = frame_.pending_slot;
        frame_.pending_ref = nullptr;
        frame_.pending_slot = Frame::kNoSlot;
        frame_.release_reg(env_, frame_.regs[c[1]]);
        frame_.regs[c[1]].set_ref(ref, 0, slot);
        frame_.has_pending = false;
        pc_ += 2;
        VMP_DISPATCH();
    }
#define VMP_BINOP_LABEL(num)                                               \
    L_binop_##num: {                                                       \
        current_op_ = num;                                                 \
        std::uint64_t r = 0;                                              \
        if (!bin_op_full(num, frame_.regs[c[2]].raw,                       \
                         frame_.regs[c[3]].raw, r)) {                      \
            VMP_ROUTE(raise("java/lang/ArithmeticException",               \
                            Status::kArithmeticFault, "/ by zero"));       \
        }                                                                  \
        store_scalar(c[1], r, shld::value_kind::LONG);                     \
        pc_ += 4;                                                          \
        VMP_DISPATCH();                                                    \
    }
        VMP_BINOP_LABEL(32) VMP_BINOP_LABEL(33) VMP_BINOP_LABEL(34)
        VMP_BINOP_LABEL(35) VMP_BINOP_LABEL(36) VMP_BINOP_LABEL(37)
        VMP_BINOP_LABEL(38) VMP_BINOP_LABEL(39) VMP_BINOP_LABEL(40)
        VMP_BINOP_LABEL(41) VMP_BINOP_LABEL(42) VMP_BINOP_LABEL(43)
        VMP_BINOP_LABEL(44) VMP_BINOP_LABEL(45) VMP_BINOP_LABEL(46)
        VMP_BINOP_LABEL(47) VMP_BINOP_LABEL(48) VMP_BINOP_LABEL(49)
        VMP_BINOP_LABEL(50) VMP_BINOP_LABEL(51) VMP_BINOP_LABEL(52)
        VMP_BINOP_LABEL(53) VMP_BINOP_LABEL(54) VMP_BINOP_LABEL(55)
        VMP_BINOP_LABEL(56) VMP_BINOP_LABEL(57) VMP_BINOP_LABEL(58)
        VMP_BINOP_LABEL(59) VMP_BINOP_LABEL(60) VMP_BINOP_LABEL(61)
        VMP_BINOP_LABEL(62) VMP_BINOP_LABEL(63)
#undef VMP_BINOP_LABEL
    L_iget:
        current_op_ = shld::opcode::IGET;
        VMP_ROUTE(do_field(shld::opcode::IGET));
    L_iput:
        current_op_ = shld::opcode::IPUT;
        VMP_ROUTE(do_field(shld::opcode::IPUT));
    L_sget:
        current_op_ = shld::opcode::SGET;
        VMP_ROUTE(do_field(shld::opcode::SGET));
    L_sput:
        current_op_ = shld::opcode::SPUT;
        VMP_ROUTE(do_field(shld::opcode::SPUT));
    L_invoke_virtual:
        current_op_ = shld::opcode::INVOKE_VIRTUAL;
        VMP_ROUTE(do_invoke(shld::opcode::INVOKE_VIRTUAL));
    L_invoke_direct:
        current_op_ = shld::opcode::INVOKE_DIRECT;
        VMP_ROUTE(do_invoke(shld::opcode::INVOKE_DIRECT));
    L_invoke_static:
        current_op_ = shld::opcode::INVOKE_STATIC;
        VMP_ROUTE(do_invoke(shld::opcode::INVOKE_STATIC));
    L_invoke_interface:
        current_op_ = shld::opcode::INVOKE_INTERFACE;
        VMP_ROUTE(do_invoke(shld::opcode::INVOKE_INTERFACE));
    L_invoke_super:
        current_op_ = shld::opcode::INVOKE_SUPER;
        VMP_ROUTE(do_invoke(shld::opcode::INVOKE_SUPER));
    L_check_cast:
        current_op_ = shld::opcode::CHECK_CAST;
        VMP_ROUTE(do_object(shld::opcode::CHECK_CAST));
    L_instance_of:
        current_op_ = shld::opcode::INSTANCE_OF;
        VMP_ROUTE(do_object(shld::opcode::INSTANCE_OF));
    L_slow: {
        current_op_ = program_.isa.decode(code_[pc_]);
        const Flow flow = step(current_op_);
        if (flow == Flow::kContinue) {
            VMP_DISPATCH();
        }
        return result_.status;
    }
    L_invalid:
        current_op_ = program_.isa.decode(code_[pc_]);
        fail_flow(Status::kInvalidOpcode);
        return result_.status;
#undef VMP_ROUTE
#undef VMP_DISPATCH
#else
        return run_checked();
#endif
    }

private:
    Status fail(Status status) noexcept {
        result_.status = status;
        return status;
    }
    Flow fail_flow(Status status) noexcept {
        result_.status = status;
        if (status == Status::kInvalidOpcode ||
            status == Status::kRegisterOutOfBounds ||
            status == Status::kPcOutOfBounds ||
            status == Status::kStepLimitExceeded) {
            result_.fault_opcode = current_op_;
            result_.fault_pc = start_pc_;
        }
        return Flow::kFail;
    }

    bool need(std::size_t len) const noexcept { return code_len_ - pc_ >= len; }
    bool reg_ok(std::uint8_t r) const noexcept {
        if (r < frame_.reg_count) return true;
        result_.fault_register = r;
        result_.fault_frame_size = frame_.reg_count;
        return false;
    }

    Flow jump(std::int32_t rel) noexcept {
        const std::int64_t target =
            static_cast<std::int64_t>(start_pc_) + static_cast<std::int64_t>(rel);
        if (target < 0 || target >= static_cast<std::int64_t>(code_len_)) {
            return fail_flow(Status::kPcOutOfBounds);
        }
        pc_ = static_cast<std::size_t>(target);
        return Flow::kContinue;
    }

    // Route a throwable through the try table in declaration order.
    // Takes ownership of one pin on `slot` (kNoSlot with a null
    // throwable on the host scalar path). Returns kContinue with
    // pc_ at the handler, or kFail with the throwable rethrown /
    // fault status recorded.
    Flow route_exception(jobject throwable, std::uint16_t slot,
                         Status fault_status) noexcept {
        for (std::uint16_t i = 0; i < meta_.try_count; ++i) {
            const container::TryEntry& t =
                program_.methods.tries[meta_.try_start_idx + i];
            if (!(t.start_pc <= start_pc_ && start_pc_ < t.end_pc)) {
                continue;
            }
            bool match = (t.catch_type_idx == 0xffffffffu);
            if (!match && env_ != nullptr && throwable != nullptr) {
                const runtime::ResolutionHandle& catch_cls =
                    resolve_class(t.catch_type_idx);
                if (catch_cls) {
                    match =
                        env_->IsInstanceOf(throwable, catch_cls.cls()) ==
                        JNI_TRUE;
                }
                if (env_->ExceptionCheck() == JNI_TRUE) {
                    env_->ExceptionClear();
                }
            }
            if (match) {
                frame_.unpin(env_, frame_.exc_slot);
                frame_.exc_ref = throwable;
                frame_.exc_slot = slot;
                if (t.handler_pc >= code_len_) {
                    return fail_flow(Status::kPcOutOfBounds);
                }
                pc_ = t.handler_pc;
                return Flow::kContinue;
            }
        }
        if (env_ != nullptr && throwable != nullptr) {
            if (nested_) {
                // Hand the throwable to the parent frame as an
                // owned local reference: transfer an exclusively
                // owned slot as-is, otherwise mint one reference
                // for the parent and drop this frame's pin.
                jobject owned = throwable;
                if (slot != Frame::kNoSlot &&
                    frame_.refs[slot].pin_count == 1 &&
                    !frame_.refs[slot].borrowed) {
                    frame_.detach_slot(slot);
                } else {
                    owned = env_->NewLocalRef(throwable);
                    frame_.unpin(env_, slot);
                }
                result_.unhandled_exception =
                    static_cast<jthrowable>(owned);
                return fail_flow(fault_status);
            }
            env_->Throw(static_cast<jthrowable>(throwable));
            frame_.unpin(env_, slot);
            return fail_flow(Status::kJniException);
        }
        frame_.unpin(env_, slot);
        return fail_flow(fault_status);
    }

    // Synthetic Java exception (div-by-zero, NPE, ...).
    Flow raise(const char* class_name, Status fault_status,
               const char* message = nullptr) noexcept {
        if (env_ == nullptr) {
            return route_exception(nullptr, Frame::kNoSlot, fault_status);
        }
        const runtime::ResolutionHandle cls =
            runtime::resolve_class_cached(env_, class_name);
        if (!cls) {
            env_->ExceptionClear();
            return fail_flow(Status::kJniException);
        }
        env_->ThrowNew(cls.cls(), message);
        return capture_jni_exception(fault_status);
    }

    Flow capture_jni_exception(Status fault_status = Status::kJniException) noexcept {
        jthrowable thrown = env_->ExceptionOccurred();
        env_->ExceptionClear();
        const std::uint16_t slot = frame_.acquire_slot(env_, thrown, false);
        return route_exception(thrown, slot, fault_status);
    }


    // After a JNI call: true when an exception is pending and has
    // been routed (flow holds the outcome).
    bool jni_failed(Flow& flow) noexcept {
        if (env_ != nullptr && env_->ExceptionCheck() == JNI_TRUE) {
            flow = capture_jni_exception();
            return true;
        }
        return false;
    }

    const char* type_findclass_name(std::uint32_t type_idx) noexcept {
        const container::PoolTypeEntry* type = program_.pools.type_at(type_idx);
        return type != nullptr
                   ? program_.pools.string_at(type->findclass_str_idx)
                   : nullptr;
    }

    // Two-level resolution: a direct-mapped per-execution cache
    // keyed by pool index and call shape sits in front of the
    // process-wide resolution cache. Loop iterations repeat the
    // same pool indices, so the hot path is an integer compare
    // with no string hashing, locking, or handle copy; the
    // global cache provides cross-call reuse and loader
    // isolation. A slot collision simply replaces the entry and
    // re-resolves through the global cache. Failures are not
    // stored at either level. The returned reference is valid
    // until the next local resolution that replaces its slot;
    // callers use it only for the immediate JNI call.
    enum LocalKind : std::uint32_t {
        kLocalClass = 0,
        kLocalMethodInstance = 1,
        kLocalMethodStatic = 2,
        // 3 reserved: INVOKE_SUPER bypasses TLS cache (keyed by declaring class).
        kLocalFieldInstance = 4,
        kLocalFieldStatic = 5,
        kLocalCtorObject = 6,
        kLocalArrayClass = 7,
        kLocalPrimitiveTypeField = 8,
        kLocalArrayElemClass = 9,
    };
    static std::uint64_t local_key(std::uint32_t idx,
                                   std::uint32_t kind) noexcept {
        return (static_cast<std::uint64_t>(idx) << 4) | kind;
    }
    struct LocalSlot {
        std::uint64_t key = ~std::uint64_t{0};
        runtime::ResolutionHandle handle;
    };
    static constexpr std::size_t kTlsCacheSize = 256;
    struct ThreadLocalCache {
        std::uint64_t program_id = 0;
        std::uint64_t loader_gen = 0;
        std::uint64_t epoch = 0;
        LocalSlot slots[kTlsCacheSize];
        void clear() noexcept {
            for (LocalSlot& s : slots) {
                s.key = ~std::uint64_t{0};
                s.handle.reset();
            }
            program_id = 0;
        }
    };
    static ThreadLocalCache& tls_resolution_cache() noexcept {
        static thread_local ThreadLocalCache cache;
        return cache;
    }
    static void flush_tls_resolution_cache() noexcept {
        tls_resolution_cache().clear();
    }
    template <typename Resolver>
    const runtime::ResolutionHandle& local_resolve(
        std::uint64_t key, Resolver&& resolver) noexcept {
        // Persist the 256-slot thread_local direct-mapped L1 cache across
        // calls on the same thread so hot methods do not heap-allocate or
        // lock the global resolution_cache shard on every invocation.
        ThreadLocalCache& cache = tls_resolution_cache();
        const std::uint64_t epoch = cached_epoch_;
        const std::uint64_t loader_gen = cached_loader_gen_;
        if (cache.program_id != program_.program_id ||
            cache.loader_gen != loader_gen || cache.epoch != epoch ||
            program_.program_id == 0) {
            cache.clear();
            cache.program_id = program_.program_id;
            cache.loader_gen = loader_gen;
            cache.epoch = epoch;
            runtime::register_thread_local_flush_hook(
                &flush_tls_resolution_cache);
        }
        // splitmix64 finalizer: pool indices are small integers
        // whose multiplicative-hash top bits cluster badly.
        std::uint64_t slot_hash = key + 0x9e3779b97f4a7c15ull;
        slot_hash = (slot_hash ^ (slot_hash >> 30)) * 0xbf58476d1ce4e5b9ull;
        slot_hash = (slot_hash ^ (slot_hash >> 27)) * 0x94d049bb133111ebull;
        LocalSlot& slot =
            cache.slots[(slot_hash ^ (slot_hash >> 31)) & (kTlsCacheSize - 1)];
        if (slot.key == key) {
            return slot.handle;
        }
        runtime::ResolutionHandle resolved = resolver();
        refresh_cache_tokens();
        if (!resolved) {
            static const runtime::ResolutionHandle empty;
            return empty;
        }
        if (cache.program_id != program_.program_id ||
            cache.loader_gen != cached_loader_gen_ ||
            cache.epoch != cached_epoch_ || program_.program_id == 0) {
            cache.clear();
            cache.program_id = program_.program_id;
            cache.loader_gen = cached_loader_gen_;
            cache.epoch = cached_epoch_;
            runtime::register_thread_local_flush_hook(
                &flush_tls_resolution_cache);
        }
        slot.key = key;
        slot.handle = std::move(resolved);
        return slot.handle;
    }

    // On failure the handle is empty and the JNI exception is
    // left pending, matching the uncached FindClass contract.
    const runtime::ResolutionHandle& resolve_class(
        std::uint32_t type_idx) noexcept {
        return local_resolve(local_key(type_idx, kLocalClass), [&] {
            const char* name = type_findclass_name(type_idx);
            if (name == nullptr || env_ == nullptr) {
                return runtime::ResolutionHandle();
            }
            return runtime::resolve_class_cached(env_, name);
        });
    }

    const char* type_descriptor(std::uint32_t type_idx) noexcept {
        const container::PoolTypeEntry* type = program_.pools.type_at(type_idx);
        return type != nullptr ? program_.pools.string_at(type->desc_str_idx) : nullptr;
    }

    void set_pending_scalar(std::uint64_t raw, std::uint8_t kind) noexcept {
        frame_.unpin(env_, frame_.pending_slot);
        frame_.pending_slot = Frame::kNoSlot;
        frame_.pending_ref = nullptr;
        frame_.pending_raw = raw;
        frame_.pending_kind = kind;
        frame_.has_pending = true;
    }
    // Takes ownership of the local reference.
    void set_pending_ref(jobject ref, std::int32_t array_len = -1,
                         std::uint8_t array_elem_kind = 0xFFu) noexcept {
        frame_.unpin(env_, frame_.pending_slot);
        frame_.pending_slot = frame_.acquire_slot(
            env_, ref, false, array_len, array_elem_kind);
        frame_.pending_ref =
            frame_.pending_slot == Frame::kNoSlot && ref != nullptr
                ? nullptr
                : ref;
        frame_.pending_raw = 0;
        frame_.pending_kind = shld::value_kind::OBJ;
        frame_.has_pending = true;
    }

    void store_scalar(std::uint8_t dst, std::uint64_t raw, std::uint8_t kind) noexcept {
        frame_.store_scalar(env_, dst, raw, kind);
    }
    void store_ref(std::uint8_t dst, jobject ref, std::uint32_t alias = 0,
                   std::int32_t array_len = -1,
                   std::uint8_t array_elem_kind = 0xFFu) noexcept {
        frame_.store_ref(env_, dst, ref, alias, false, array_len,
                         array_elem_kind);
    }

    // RETURN_OBJ ownership transfer: an exclusively owned slot
    // (pin_count == 1, not borrowed) hands its local reference
    // to the caller with no JNI call; a shared or borrowed slot
    // mints one new local reference for the caller.
    jobject take_return_ref(const VReg& reg) noexcept {
        if (reg.ref_handle == nullptr || env_ == nullptr) {
            return reg.ref_handle;
        }
        if (reg.ref_slot != Frame::kNoSlot) {
            runtime::RefSlot& slot = frame_.refs[reg.ref_slot];
            if (slot.pin_count == 1 && !slot.borrowed) {
                jobject ref = slot.local_ref;
                slot.local_ref = nullptr;
                slot.pin_count = 0;
                slot.array_elem_kind = 0xFFu;
                slot.array_len =
                    frame_.free_head == Frame::kNoSlot
                        ? -1
                        : static_cast<std::int32_t>(frame_.free_head);
                frame_.free_head = reg.ref_slot;
                ++frame_.free_slots;
                return ref;
            }
        }
        return env_->NewLocalRef(reg.ref_handle);
    }

    // Cached array metadata for a register, probing JNI once
    // when the slot has not been probed yet. Returns the array
    // length; when elem_kind_out is non-null and the operand
    // kind is the INT/LONG width class, also resolves the
    // actual component kind (FLOAT/DOUBLE vs INT/LONG).
    std::int32_t array_length_cached(const VReg& reg) noexcept {
        if (reg.ref_slot != Frame::kNoSlot) {
            runtime::RefSlot& slot = frame_.refs[reg.ref_slot];
            if (slot.array_len >= 0) return slot.array_len;
            const jsize length =
                env_->GetArrayLength(static_cast<jarray>(reg.ref_handle));
            slot.array_len = length;
            return length;
        }
        return env_->GetArrayLength(static_cast<jarray>(reg.ref_handle));
    }

    // jvalue argument buffer: stack storage for the common
    // parameter counts, heap only beyond that, so invoke does
    // not allocate per call.
    struct ArgBuffer {
        jvalue stack[16];
        std::vector<jvalue> heap;
        jvalue* data = stack;
        void prepare(std::uint8_t param_count) {
            if (param_count > 16) {
                heap.resize(param_count);
                data = heap.data();
            }
        }
    };

    // Build jvalue arguments from argv register slots. `first` is
    // the argv index of the first business argument (1 when argv[0]
    // is the receiver). Wide kinds consume two slots. `out` must
    // hold param_count values.
    bool build_args(const std::uint8_t* argv,
                    std::size_t argc,
                    std::size_t first,
                    const std::uint8_t* param_kinds,
                    std::uint8_t param_count,
                    jvalue* out) noexcept {
        result_.fault_register = -1;
        std::size_t slot = first;
        for (std::uint8_t i = 0; i < param_count; ++i) {
            if (slot >= argc) {
                return false;
            }
            if (!reg_ok(argv[slot])) {
                return false;
            }
            const VReg& reg = frame_.regs[argv[slot]];
            jvalue v{};
            switch (param_kinds[i]) {
                case shld::value_kind::BOOL: v.z = static_cast<jboolean>(reg.raw & 1u); break;
                case shld::value_kind::BYTE: v.b = static_cast<jbyte>(reg.raw); break;
                case shld::value_kind::CHAR: v.c = static_cast<jchar>(reg.raw); break;
                case shld::value_kind::SHORT: v.s = static_cast<jshort>(reg.raw); break;
                case shld::value_kind::INT: v.i = reg.as_i32(); break;
                case shld::value_kind::LONG: v.j = reg.as_i64(); break;
                case shld::value_kind::FLOAT: v.f = f32_of(reg.raw); break;
                case shld::value_kind::DOUBLE: v.d = f64_of(reg.raw); break;
                case shld::value_kind::OBJ: v.l = reg.ref_handle; break;
                default: return false;
            }
            out[i] = v;
            slot += (param_kinds[i] == shld::value_kind::LONG ||
                     param_kinds[i] == shld::value_kind::DOUBLE)
                        ? 2
                        : 1;
        }
        return slot == argc;
    }

    Flow step(std::uint8_t op) noexcept;

    Flow do_invoke(std::uint8_t op) noexcept;
    // VMP -> VMP direct dispatch. Returns true when the call
    // was handled (direct child frame, or an exception routed
    // through this frame's try table) with the outcome in
    // `flow`; false means fall through to the JNI call path.
    // The call shape comes from `op` alone, never from
    // PoolMethodEntry::flags.
    bool invoke_vmp_direct(std::uint8_t op,
                           const container::PoolMethodEntry& method,
                           const container::DispatchSlice& slice,
                           const std::uint8_t* argv, std::size_t argc,
                           const std::uint8_t* kinds, jobject receiver,
                           Flow& flow) noexcept;
    Flow do_field(std::uint8_t op) noexcept;
    Flow do_array(std::uint8_t op) noexcept;
    Flow do_object(std::uint8_t op) noexcept;

    const container::VmpProgram& program_;
    const container::MethodMeta& meta_;
    Frame& frame_;
    JNIEnv* env_;
    std::size_t max_steps_;
    ExecuteResult& result_;
    const std::uint8_t* code_ = nullptr;
    std::size_t code_len_ = 0;
    std::size_t pc_ = 0;
    std::size_t start_pc_ = 0;
    std::uint8_t current_op_ = 0;
    void refresh_cache_tokens() noexcept {
        cached_epoch_ = runtime::resolution_cache_epoch();
        cached_loader_gen_ = runtime::app_class_loader_generation();
    }

    std::uint64_t cached_epoch_ = 0;
    std::uint64_t cached_loader_gen_ = 0;
    std::uint32_t depth_ = 0;
    // True for VMP -> VMP child frames: uncaught exceptions
    // return through ExecuteResult::unhandled_exception for the
    // parent frame to route, never through env->Throw().
    bool nested_ = false;

};

Flow Runner::step(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    switch (op) {
        case NOP:
            pc_ += 1;
            return Flow::kContinue;
        case MOVE_32:
        case MOVE_64:
        case MOVE_OBJ: {
            if (!need(3)) return fail_flow(Status::kPcOutOfBounds);
            const std::uint8_t dst = c[1];
            const std::uint8_t src = c[2];
            if (!reg_ok(dst) || !reg_ok(src)) return fail_flow(Status::kRegisterOutOfBounds);
            if (op == MOVE_OBJ) {
                // Share the source RefSlot: zero JNI calls, and
                // the array metadata cache travels with it.
                const VReg& src_reg = frame_.regs[src];
                const std::uint16_t slot = src_reg.ref_slot;
                const jobject ref = src_reg.ref_handle;
                const std::uint32_t alias = src_reg.alias_id;
                frame_.pin(slot);
                frame_.release_reg(env_, frame_.regs[dst]);
                frame_.regs[dst].set_ref(ref, alias, slot);
            } else {
                store_scalar(dst, frame_.regs[src].raw,
                             op == MOVE_64 ? shld::value_kind::LONG : shld::value_kind::INT);
            }
            pc_ += 3;
            return Flow::kContinue;
        }
        case CONST_32: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::int32_t v = read_i32_le(c + 2);
            store_scalar(c[1], static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                         shld::value_kind::INT);
            pc_ += 6;
            return Flow::kContinue;
        }
        case CONST_64: {
            if (!need(10)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            store_scalar(c[1], read_u64_le(c + 2), shld::value_kind::LONG);
            pc_ += 10;
            return Flow::kContinue;
        }
        case CONST_NULL: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            store_ref(c[1], nullptr);
            pc_ += 2;
            return Flow::kContinue;
        }
        case RETURN_VOID:
            result_.status = Status::kOk;
            result_.ret_kind = shld::value_kind::VOID;
            return Flow::kReturn;
        case RETURN_32:
        case RETURN_64:
        case RETURN_OBJ: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const VReg& reg = frame_.regs[c[1]];
            result_.status = Status::kOk;
            if (op == RETURN_32) {
                result_.ret_kind = shld::value_kind::INT;
                result_.i32_value = reg.as_i32();
                result_.i64_value =
                    static_cast<std::uint64_t>(static_cast<std::int64_t>(reg.as_i32()));
            } else if (op == RETURN_64) {
                result_.ret_kind = shld::value_kind::LONG;
                result_.i64_value = reg.raw;
                result_.i32_value = reg.as_i32();
            } else {
                result_.ret_kind = shld::value_kind::OBJ;
                result_.obj_value = take_return_ref(reg);
            }
            return Flow::kReturn;
        }
        case GOTO: {
            if (!need(5)) return fail_flow(Status::kPcOutOfBounds);
            return jump(read_i32_le(c + 1));
        }
        case IF_I32:
        case IF_OBJ: {
            if (!need(8)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            bool taken = false;
            if (op == IF_I32) {
                if (!eval_branch_condition(c[3], frame_.regs[c[1]].as_i32(),
                                           frame_.regs[c[2]].as_i32(), taken)) {
                    return fail_flow(Status::kInvalidOpcode);
                }
            } else {
                jobject a = frame_.regs[c[1]].ref_handle;
                jobject b = frame_.regs[c[2]].ref_handle;
                const bool equal = env_ != nullptr
                                       ? env_->IsSameObject(a, b) == JNI_TRUE
                                       : a == b;
                if (!eval_branch_condition(c[3], equal ? 0 : 1, 0, taken)) {
                    return fail_flow(Status::kInvalidOpcode);
                }
            }
            if (taken) return jump(read_i32_le(c + 4));
            pc_ += 8;
            return Flow::kContinue;
        }
        case IF_I32Z:
        case IF_OBJZ: {
            if (!need(7)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::int32_t lhs = op == IF_I32Z
                                         ? frame_.regs[c[1]].as_i32()
                                         : (frame_.regs[c[1]].ref_handle != nullptr ? 1 : 0);
            bool taken = false;
            if (!eval_branch_condition(c[2], lhs, 0, taken)) {
                return fail_flow(Status::kInvalidOpcode);
            }
            if (taken) return jump(read_i32_le(c + 3));
            pc_ += 7;
            return Flow::kContinue;
        }
        case SWITCH: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint32_t count = read_u32_le(c + 2);
            const std::size_t avail = code_len_ - pc_;
            if (avail < 10 || static_cast<std::size_t>(count) > (avail - 10) / 8) {
                return fail_flow(Status::kPcOutOfBounds);
            }
            const std::int32_t value = frame_.regs[c[1]].as_i32();
            std::int32_t rel = read_i32_le(c + 6 + static_cast<std::size_t>(count) * 8);
            if (meta_.verified) {
                // Keys are strictly ascending (load-time
                // verified): binary search.
                std::uint32_t lo = 0;
                std::uint32_t hi = count;
                while (lo < hi) {
                    const std::uint32_t mid = lo + (hi - lo) / 2;
                    const std::uint8_t* entry =
                        c + 6 + static_cast<std::size_t>(mid) * 8;
                    const std::int32_t key = read_i32_le(entry);
                    if (key == value) {
                        rel = read_i32_le(entry + 4);
                        break;
                    }
                    if (key < value) {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
            } else {
                for (std::uint32_t i = 0; i < count; ++i) {
                    const std::uint8_t* entry = c + 6 + static_cast<std::size_t>(i) * 8;
                    if (read_i32_le(entry) == value) {
                        rel = read_i32_le(entry + 4);
                        break;
                    }
                }
            }
            return jump(rel);
        }
        case THROW: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const VReg& reg = frame_.regs[c[1]];
            if (reg.ref_handle == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            // Pin the register's slot for the exception route;
            // no new local reference is minted.
            frame_.pin(reg.ref_slot);
            return route_exception(reg.ref_handle, reg.ref_slot,
                                   Status::kJniException);
        }
        case MOVE_EXC: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject exc = frame_.exc_ref;
            const std::uint16_t slot = frame_.exc_slot;
            frame_.exc_ref = nullptr;
            frame_.exc_slot = Frame::kNoSlot;
            frame_.release_reg(env_, frame_.regs[c[1]]);
            frame_.regs[c[1]].set_ref(exc, 0, slot);
            pc_ += 2;
            return Flow::kContinue;
        }
        case CMP_WIDE: {
            if (!need(5)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2]) || !reg_ok(c[3])) {
                return fail_flow(Status::kRegisterOutOfBounds);
            }
            const std::int32_t v =
                cmp_wide(c[4], frame_.regs[c[2]].raw, frame_.regs[c[3]].raw);
            store_scalar(c[1], static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                         shld::value_kind::INT);
            pc_ += 5;
            return Flow::kContinue;
        }
        case UNARY_OP:
        case CAST_NUM: {
            if (!need(4)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            store_scalar(c[1], unary_op_full(op == CAST_NUM, c[3], frame_.regs[c[2]].raw),
                         shld::value_kind::LONG);
            pc_ += 4;
            return Flow::kContinue;
        }
        case BIN_I32_IMM: {
            if (!need(9)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::int32_t imm = read_i32_le(c + 3);
            const std::int32_t a = frame_.regs[c[2]].as_i32();
            const std::int32_t lhs = c[8] == 1 ? imm : a;
            const std::int32_t rhs = c[8] == 1 ? a : imm;
            std::int32_t r = 0;
            if (!bin_i32(c[7], lhs, rhs, r)) {
                if (c[7] > shld::bin_op::USHR) return fail_flow(Status::kInvalidOpcode);
                return raise("java/lang/ArithmeticException", Status::kArithmeticFault, "/ by zero");
            }
            store_scalar(c[1], static_cast<std::uint64_t>(static_cast<std::int64_t>(r)),
                         shld::value_kind::INT);
            pc_ += 9;
            return Flow::kContinue;
        }
        case MOVE_RESULT_32:
        case MOVE_RESULT_64:
        case MOVE_RESULT_OBJ: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            if (!frame_.has_pending) return fail_flow(Status::kInvalidOpcode);
            if (op == MOVE_RESULT_OBJ) {
                jobject ref = frame_.pending_ref;
                const std::uint16_t slot = frame_.pending_slot;
                frame_.pending_ref = nullptr;
                frame_.pending_slot = Frame::kNoSlot;
                frame_.release_reg(env_, frame_.regs[c[1]]);
                frame_.regs[c[1]].set_ref(ref, 0, slot);
            } else {
                store_scalar(c[1], frame_.pending_raw, frame_.pending_kind);
            }
            frame_.has_pending = false;
            pc_ += 2;
            return Flow::kContinue;
        }
        case MONITOR_ENTER:
        case MONITOR_EXIT: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const VReg& mon_reg = frame_.regs[c[1]];
            jobject ref = mon_reg.ref_handle;
            if (ref == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            if (env_ == nullptr) return fail_flow(Status::kUnsupported);
            if (op == MONITOR_ENTER) {
                if (env_->MonitorEnter(ref) != 0) {
                    Flow flow;
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kJniException);
                }
                // Pin the register's slot on the fast path so the
                // monitor object stays alive even if overwritten;
                // fall back to an independent local ref when
                // deep monitor nesting approaches ref_cap.
                if (mon_reg.ref_slot != Frame::kNoSlot &&
                    frame_.free_slots > 4) {
                    frame_.pin(mon_reg.ref_slot);
                    frame_.monitors.push_back(
                        Frame::HeldMonitor{mon_reg.ref_slot, nullptr});
                } else {
                    frame_.monitors.push_back(Frame::HeldMonitor{
                        Frame::kNoSlot, env_->NewLocalRef(ref)});
                }
            } else {
                if (env_->MonitorExit(ref) != 0) {
                    Flow flow;
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kJniException);
                }
                for (std::size_t i = frame_.monitors.size(); i-- > 0;) {
                    const Frame::HeldMonitor held_mon = frame_.monitors[i];
                    jobject held = held_mon.slot != Frame::kNoSlot
                                       ? frame_.refs[held_mon.slot].local_ref
                                       : held_mon.owned_ref;
                    if (env_->IsSameObject(held, ref) == JNI_TRUE) {
                        frame_.monitors.erase(i);
                        if (held_mon.slot != Frame::kNoSlot) {
                            frame_.unpin(env_, held_mon.slot);
                        } else if (held_mon.owned_ref != nullptr) {
                            env_->DeleteLocalRef(held_mon.owned_ref);
                        }
                        break;
                    }
                }
            }
            pc_ += 2;
            return Flow::kContinue;
        }
        default:
            break;
    }
    if (op >= ADD_I32 && op <= REM_F64) {
        if (!need(4)) return fail_flow(Status::kPcOutOfBounds);
        if (!reg_ok(c[1]) || !reg_ok(c[2]) || !reg_ok(c[3])) {
            return fail_flow(Status::kRegisterOutOfBounds);
        }
        std::uint64_t r = 0;
        if (!bin_op_full(op, frame_.regs[c[2]].raw, frame_.regs[c[3]].raw, r)) {
            return raise("java/lang/ArithmeticException", Status::kArithmeticFault, "/ by zero");
        }
        store_scalar(c[1], r, shld::value_kind::LONG);
        pc_ += 4;
        return Flow::kContinue;
    }
    if (op == CONST_STR || op == CONST_CLASS || op == NEW_INSTANCE || op == NEW_OBJECT ||
        op == CHECK_CAST || op == INSTANCE_OF) {
        return do_object(op);
    }
    if (op == NEW_ARRAY || op == ARRAY_LEN || op == AGET || op == APUT ||
        op == FILL_ARRAY || op == FILLED_NEW_ARRAY) {
        return do_array(op);
    }
    if (op == IGET || op == IPUT || op == SGET || op == SPUT) {
        return do_field(op);
    }
    if (op >= INVOKE_VIRTUAL && op <= INVOKE_SUPER) {
        return do_invoke(op);
    }
    return fail_flow(Status::kInvalidOpcode);
}

Flow Runner::do_object(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    if (env_ == nullptr) return fail_flow(Status::kUnsupported);
    Flow flow;
    switch (op) {
        case CONST_STR: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint32_t pool_idx = read_u32_le(c + 2);
            const char* text = program_.pools.string_at(pool_idx);
            if (text == nullptr) return fail_flow(Status::kInvalidOpcode);
            // Interned + cached: identity must match ART literals.
            jobject str = runtime::interned_string(env_, pool_idx, text);
            if (jni_failed(flow)) return flow;
            store_ref(c[1], str);
            pc_ += 6;
            return Flow::kContinue;
        }
        case CONST_CLASS: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint32_t type_idx = read_u32_le(c + 2);
            const char* desc = type_descriptor(type_idx);
            // Primitive class literals (int.class etc.): FindClass
            // has no name for them; read the wrapper TYPE field.
            const char* wrapper = nullptr;
            if (desc != nullptr && desc[0] != '\0' && desc[1] == '\0') {
                switch (desc[0]) {
                    case 'Z': wrapper = "java/lang/Boolean"; break;
                    case 'B': wrapper = "java/lang/Byte"; break;
                    case 'C': wrapper = "java/lang/Character"; break;
                    case 'S': wrapper = "java/lang/Short"; break;
                    case 'I': wrapper = "java/lang/Integer"; break;
                    case 'J': wrapper = "java/lang/Long"; break;
                    case 'F': wrapper = "java/lang/Float"; break;
                    case 'D': wrapper = "java/lang/Double"; break;
                    case 'V': wrapper = "java/lang/Void"; break;
                    default: break;
                }
            }
            if (wrapper != nullptr) {
                const runtime::ResolutionHandle& type_field = local_resolve(
                    local_key(static_cast<std::uint8_t>(desc[0]),
                              kLocalPrimitiveTypeField),
                    [&] {
                        return runtime::resolve_field_cached(
                            env_, true, wrapper, "TYPE",
                            "Ljava/lang/Class;");
                    });
                jobject type_obj = type_field
                    ? env_->GetStaticObjectField(type_field.cls(),
                                                 type_field.fid())
                    : nullptr;
                if (type_obj == nullptr) {
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kInvalidOpcode);
                }
                store_ref(c[1], type_obj);
                pc_ += 6;
                return Flow::kContinue;
            }
            const runtime::ResolutionHandle& cls = resolve_class(type_idx);
            if (!cls) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            store_ref(c[1], env_->NewLocalRef(cls.cls()));
            pc_ += 6;
            return Flow::kContinue;
        }
        case NEW_INSTANCE: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint32_t type_idx = read_u32_le(c + 2);
            const char* desc = type_descriptor(type_idx);
            if (desc != nullptr && std::strcmp(desc, "Ljava/lang/String;") == 0) {
                // Delayed construction: AllocObject on String is
                // illegal on ART; the paired <init> invoke creates
                // the instance and backfills alias slots (§4).
                const std::uint32_t alias = frame_.next_alias++;
                frame_.has_uninit_flow = true;
                frame_.uninit_strings.push_back(alias);
                store_ref(c[1], nullptr, alias);
                pc_ += 6;
                return Flow::kContinue;
            }
            const runtime::ResolutionHandle& cls = resolve_class(type_idx);
            if (!cls) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            jobject obj = env_->AllocObject(cls.cls());
            if (jni_failed(flow)) return flow;
            store_ref(c[1], obj);
            pc_ += 6;
            return Flow::kContinue;
        }
        case NEW_OBJECT: {
            // dst type_idx method_idx argc argv[argc]; argv[0] is
            // the receiver slot (the destination register).
            if (!need(10)) return fail_flow(Status::kPcOutOfBounds);
            const std::uint8_t dst = c[1];
            const std::uint32_t type_idx = read_u32_le(c + 2);
            const std::uint32_t method_idx = read_u32_le(c + 6);
            if (!need(11)) return fail_flow(Status::kPcOutOfBounds);
            const std::size_t argc = c[10];
            if (!need(11 + argc)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(dst)) return fail_flow(Status::kRegisterOutOfBounds);
            const container::PoolMethodEntry* method = program_.pools.method_at(method_idx);
            if (method == nullptr) return fail_flow(Status::kInvalidOpcode);
            const std::uint8_t* kinds = program_.pools.method_param_kinds(*method);
            if (kinds == nullptr) return fail_flow(Status::kInvalidOpcode);
            ArgBuffer args;
            args.prepare(method->param_count);
            if (!build_args(c + 11, argc, 1, kinds, method->param_count,
                            args.data)) {
                return fail_flow(result_.fault_register >= 0
                                     ? Status::kRegisterOutOfBounds
                                     : Status::kInvalidOpcode);
            }
            const char* name = program_.pools.string_at(method->name_str_idx);
            const char* desc = program_.pools.string_at(method->desc_str_idx);
            const runtime::ResolutionHandle& ctor = local_resolve(
                (static_cast<std::uint64_t>(type_idx) << 36) |
                    local_key(method_idx, kLocalCtorObject),
                [&] {
                    return runtime::resolve_method_cached(
                        env_, false, type_findclass_name(type_idx), name,
                        desc);
                });
            if (!ctor) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            jobject obj = env_->NewObjectA(
                ctor.cls(), ctor.mid(),
                method->param_count == 0 ? nullptr : args.data);
            refresh_cache_tokens();
            if (jni_failed(flow)) return flow;
            store_ref(dst, obj);
            pc_ += 11 + argc;
            return Flow::kContinue;
        }
        case CHECK_CAST: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject ref = frame_.regs[c[1]].ref_handle;
            if (ref != nullptr) {
                const runtime::ResolutionHandle& cls =
                    resolve_class(read_u32_le(c + 2));
                if (!cls) {
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kInvalidOpcode);
                }
                if (env_->IsInstanceOf(ref, cls.cls()) != JNI_TRUE) {
                    return raise("java/lang/ClassCastException", Status::kJniException);
                }
            }
            pc_ += 6;
            return Flow::kContinue;
        }
        case INSTANCE_OF: {
            if (!need(7)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject ref = frame_.regs[c[2]].ref_handle;
            std::int32_t result = 0;
            if (ref != nullptr) {
                const runtime::ResolutionHandle& cls =
                    resolve_class(read_u32_le(c + 3));
                if (!cls) {
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kInvalidOpcode);
                }
                result = env_->IsInstanceOf(ref, cls.cls()) == JNI_TRUE ? 1 : 0;
            }
            store_scalar(c[1], static_cast<std::uint64_t>(result), shld::value_kind::BOOL);
            pc_ += 7;
            return Flow::kContinue;
        }
        default:
            return fail_flow(Status::kInvalidOpcode);
    }
}

Flow Runner::do_array(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    if (env_ == nullptr) return fail_flow(Status::kUnsupported);
    Flow flow;

    auto new_array_of = [&](std::uint32_t type_idx, const char* desc,
                            jsize length, jobject& out) -> bool {
        // desc is the array descriptor, e.g. "[I" or "[Ljava/lang/String;".
        if (desc == nullptr || desc[0] != '[' || desc[1] == '\0') return false;
        switch (desc[1]) {
            case 'Z': out = env_->NewBooleanArray(length); return true;
            case 'B': out = env_->NewByteArray(length); return true;
            case 'C': out = env_->NewCharArray(length); return true;
            case 'S': out = env_->NewShortArray(length); return true;
            case 'I': out = env_->NewIntArray(length); return true;
            case 'J': out = env_->NewLongArray(length); return true;
            case 'F': out = env_->NewFloatArray(length); return true;
            case 'D': out = env_->NewDoubleArray(length); return true;
            default: break;
        }
        // Object / nested array component (per-frame + global cached,
        // stack-buffered for normal class names to avoid heap churn).
        const runtime::ResolutionHandle& elem_cls = local_resolve(
            local_key(type_idx, kLocalArrayElemClass),
            [&]() -> runtime::ResolutionHandle {
                char stack_buf[256];
                std::string heap_buf;
                const char* comp_name = nullptr;
                if (desc[1] == 'L') {
                    const std::size_t len = std::strlen(desc);
                    if (len < 4 || desc[len - 1] != ';') {
                        return runtime::ResolutionHandle{};
                    }
                    const std::size_t comp_len = len - 3;
                    if (comp_len < sizeof(stack_buf)) {
                        std::memcpy(stack_buf, desc + 2, comp_len);
                        stack_buf[comp_len] = '\0';
                        comp_name = stack_buf;
                    } else {
                        heap_buf.assign(desc + 2, comp_len);
                        comp_name = heap_buf.c_str();
                    }
                } else {
                    comp_name = desc + 1;
                }
                return runtime::resolve_class_cached(env_, comp_name);
            });
        if (!elem_cls) return false;
        out = env_->NewObjectArray(length, elem_cls.cls(), nullptr);
        return true;
    };

    switch (op) {
        case NEW_ARRAY: {
            if (!need(7)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::int32_t length = frame_.regs[c[2]].as_i32();
            if (length < 0) {
                char message[32];
                std::snprintf(message, sizeof(message), "%d", length);
                return raise("java/lang/NegativeArraySizeException",
                             Status::kJniException, message);
            }
            const std::uint32_t type_idx = read_u32_le(c + 3);
            const char* array_desc = type_descriptor(type_idx);
            jobject array = nullptr;
            if (!new_array_of(type_idx, array_desc, length, array)) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            if (jni_failed(flow)) return flow;
            store_ref(c[1], array, 0, length,
                      array_component_kind(array_desc));
            pc_ += 7;
            return Flow::kContinue;
        }
        case ARRAY_LEN: {
            if (!need(3)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            const VReg& array_reg = frame_.regs[c[2]];
            if (array_reg.ref_handle == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            const std::int32_t length = array_length_cached(array_reg);
            store_scalar(c[1],
                         static_cast<std::uint64_t>(
                             static_cast<std::int64_t>(length)),
                         shld::value_kind::INT);
            pc_ += 3;
            return Flow::kContinue;
        }
        case AGET:
        case APUT: {
            if (!need(5)) return fail_flow(Status::kPcOutOfBounds);
            const std::uint8_t kind = c[1];
            const std::uint8_t value_reg = c[2];
            const std::uint8_t array_reg = c[3];
            const std::uint8_t index_reg = c[4];
            if (!reg_ok(value_reg) || !reg_ok(array_reg) || !reg_ok(index_reg)) {
                return fail_flow(Status::kRegisterOutOfBounds);
            }
            const VReg& array_vreg = frame_.regs[array_reg];
            jobject array = array_vreg.ref_handle;
            if (array == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            const std::int32_t index = frame_.regs[index_reg].as_i32();
            const std::int32_t length = array_length_cached(array_vreg);
            if (index < 0 || index >= length) {
                char message[96];
                std::snprintf(message, sizeof(message),
                              "length=%d; index=%d", length, index);
                return raise("java/lang/ArrayIndexOutOfBoundsException",
                             Status::kJniException, message);
            }
            const bool is_get = op == AGET;
            // DEX aget/aput is generic over int and float, and
            // aget-wide/aput-wide over long and double; the emitted
            // kind therefore only records the width class (INT or
            // LONG). Dispatch the typed JNI region call by the
            // array's actual component type: an int region call on
            // a float array is a JNI type mismatch and ART aborts.
            std::uint8_t elem_kind = kind;
            if (kind == shld::value_kind::INT ||
                kind == shld::value_kind::LONG) {
                const bool wide = kind == shld::value_kind::LONG;
                runtime::RefSlot* slot =
                    array_vreg.ref_slot == Frame::kNoSlot
                        ? nullptr
                        : &frame_.refs[array_vreg.ref_slot];
                if (slot != nullptr && slot->array_elem_kind != 0xFFu) {
                    // Probed once (or known from NEW_ARRAY): the
                    // hot loop pays no IsInstanceOf per element.
                    if (slot->array_elem_kind ==
                            (wide ? shld::value_kind::DOUBLE
                                  : shld::value_kind::FLOAT) ||
                        slot->array_elem_kind == kind) {
                        elem_kind = slot->array_elem_kind;
                    }
                } else {
                    const runtime::ResolutionHandle& array_cls =
                        local_resolve(
                            local_key(wide ? 1 : 0, kLocalArrayClass),
                            [&] {
                                return runtime::resolve_class_cached(
                                    env_, wide ? "[D" : "[F");
                            });
                    if (!array_cls) {
                        env_->ExceptionClear();
                        return fail_flow(Status::kJniException);
                    }
                    const bool floating =
                        env_->IsInstanceOf(array, array_cls.cls()) ==
                        JNI_TRUE;
                    if (floating) {
                        elem_kind = wide ? shld::value_kind::DOUBLE
                                         : shld::value_kind::FLOAT;
                    }
                    if (slot != nullptr) {
                        slot->array_elem_kind = elem_kind;
                    }
                }
            }
            // Register slots hold float/double as bit patterns; a put
    // must reinterpret the bits (f32_of/f64_of), never convert
    // the integer numerically -- static_cast<jfloat>(bits) turns
    // e.g. 48.0f into ~1.1e9 and any loop bounded by that field
    // runs to the interpreter step limit.
    std::uint64_t raw = frame_.regs[value_reg].raw;
            jobject ref = frame_.regs[value_reg].ref_handle;
            switch (elem_kind) {
                case shld::value_kind::BOOL: {
                    jboolean v = static_cast<jboolean>(raw & 1u);
                    if (is_get) env_->GetBooleanArrayRegion(static_cast<jbooleanArray>(array), index, 1, &v);
                    else env_->SetBooleanArrayRegion(static_cast<jbooleanArray>(array), index, 1, &v);
                    raw = v & 1u;
                    break;
                }
                case shld::value_kind::BYTE: {
                    jbyte v = static_cast<jbyte>(raw);
                    if (is_get) env_->GetByteArrayRegion(static_cast<jbyteArray>(array), index, 1, &v);
                    else env_->SetByteArrayRegion(static_cast<jbyteArray>(array), index, 1, &v);
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(v));
                    break;
                }
                case shld::value_kind::CHAR: {
                    jchar v = static_cast<jchar>(raw);
                    if (is_get) env_->GetCharArrayRegion(static_cast<jcharArray>(array), index, 1, &v);
                    else env_->SetCharArrayRegion(static_cast<jcharArray>(array), index, 1, &v);
                    raw = v;
                    break;
                }
                case shld::value_kind::SHORT: {
                    jshort v = static_cast<jshort>(raw);
                    if (is_get) env_->GetShortArrayRegion(static_cast<jshortArray>(array), index, 1, &v);
                    else env_->SetShortArrayRegion(static_cast<jshortArray>(array), index, 1, &v);
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(v));
                    break;
                }
                case shld::value_kind::INT: {
                    jint v = static_cast<jint>(raw);
                    if (is_get) env_->GetIntArrayRegion(static_cast<jintArray>(array), index, 1, &v);
                    else env_->SetIntArrayRegion(static_cast<jintArray>(array), index, 1, &v);
                    raw = static_cast<std::uint64_t>(
                        static_cast<std::int64_t>(v));
                    break;
                }
                case shld::value_kind::FLOAT: {
                    // Typed region: int region on a float array is
                    // a JNI type mismatch (CheckJNI aborts).
                    jfloat v = f32_of(raw);
                    if (is_get) env_->GetFloatArrayRegion(static_cast<jfloatArray>(array), index, 1, &v);
                    else env_->SetFloatArrayRegion(static_cast<jfloatArray>(array), index, 1, &v);
                    raw = bits_of(v);
                    break;
                }
                case shld::value_kind::LONG: {
                    jlong v = static_cast<jlong>(raw);
                    if (is_get) env_->GetLongArrayRegion(static_cast<jlongArray>(array), index, 1, &v);
                    else env_->SetLongArrayRegion(static_cast<jlongArray>(array), index, 1, &v);
                    raw = static_cast<std::uint64_t>(v);
                    break;
                }
                case shld::value_kind::DOUBLE: {
                    jdouble v = f64_of(raw);
                    if (is_get) env_->GetDoubleArrayRegion(static_cast<jdoubleArray>(array), index, 1, &v);
                    else env_->SetDoubleArrayRegion(static_cast<jdoubleArray>(array), index, 1, &v);
                    raw = bits_of(v);
                    break;
                }
                case shld::value_kind::OBJ: {
                    if (is_get) {
                        ref = env_->GetObjectArrayElement(static_cast<jobjectArray>(array), index);
                    } else {
                        env_->SetObjectArrayElement(static_cast<jobjectArray>(array), index, ref);
                    }
                    break;
                }
                default:
                    return fail_flow(Status::kInvalidOpcode);
            }
            if (jni_failed(flow)) return flow;
            if (is_get) {
                if (kind == shld::value_kind::OBJ) {
                    store_ref(value_reg, ref);
                } else {
                    store_scalar(value_reg, raw, elem_kind);
                }
            }
            pc_ += 5;
            return Flow::kContinue;
        }
        case FILL_ARRAY: {
            if (!need(8)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint16_t width = static_cast<std::uint16_t>(c[2] | (c[3] << 8));
            const std::uint32_t byte_len = read_u32_le(c + 4);
            const std::size_t avail = code_len_ - pc_;
            if (static_cast<std::size_t>(byte_len) > avail - 8) {
                return fail_flow(Status::kPcOutOfBounds);
            }
            jobject array = frame_.regs[c[1]].ref_handle;
            if (array == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            if (width != 1 && width != 2 && width != 4 && width != 8) {
                return fail_flow(Status::kInvalidOpcode);
            }
            if (byte_len % width != 0 ||
                byte_len / width > static_cast<std::uint32_t>(INT32_MAX)) {
                return fail_flow(Status::kInvalidOpcode);
            }
            const jsize count = static_cast<jsize>(byte_len / width);
            const std::uint8_t* data = c + 8;
            // Width alone does not identify the element type
            // (boolean/byte, char/short, int/float, long/double),
            // so a typed region call can mismatch the array type.
            // A primitive-array critical section copies the raw
            // payload for any primitive component type.
            const std::int32_t length =
                array_length_cached(frame_.regs[c[1]]);
            if (count > length) {
                char message[96];
                std::snprintf(message, sizeof(message),
                              "length=%d; index=%d", length, count - 1);
                return raise("java/lang/ArrayIndexOutOfBoundsException",
                             Status::kJniException, message);
            }
            if (byte_len == 0) {
                pc_ += 8;
                return Flow::kContinue;
            }
            void* critical = env_->GetPrimitiveArrayCritical(
                static_cast<jarray>(array), nullptr);
            if (critical == nullptr) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kJniException);
            }
            std::memcpy(critical, data, byte_len);
            env_->ReleasePrimitiveArrayCritical(
                static_cast<jarray>(array), critical, 0);
            if (jni_failed(flow)) return flow;
            pc_ += 8 + byte_len;
            return Flow::kContinue;
        }
        case FILLED_NEW_ARRAY: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            const std::uint32_t type_idx = read_u32_le(c + 1);
            const std::size_t argc = c[5];
            if (!need(6 + argc)) return fail_flow(Status::kPcOutOfBounds);
            const char* desc = type_descriptor(type_idx);
            jobject array = nullptr;
            if (!new_array_of(type_idx, desc, static_cast<jsize>(argc), array)) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            if (jni_failed(flow)) return flow;
            const char component = desc[1];
            for (std::size_t i = 0; i < argc; ++i) {
                const std::uint8_t r = c[6 + i];
                if (!reg_ok(r)) {
                    env_->DeleteLocalRef(array);
                    return fail_flow(Status::kRegisterOutOfBounds);
                }
                const VReg& reg = frame_.regs[r];
                const jsize index = static_cast<jsize>(i);
                switch (component) {
                    case 'Z': { jboolean v = static_cast<jboolean>(reg.raw & 1u); env_->SetBooleanArrayRegion(static_cast<jbooleanArray>(array), index, 1, &v); break; }
                    case 'B': { jbyte v = static_cast<jbyte>(reg.raw); env_->SetByteArrayRegion(static_cast<jbyteArray>(array), index, 1, &v); break; }
                    case 'C': { jchar v = static_cast<jchar>(reg.raw); env_->SetCharArrayRegion(static_cast<jcharArray>(array), index, 1, &v); break; }
                    case 'S': { jshort v = static_cast<jshort>(reg.raw); env_->SetShortArrayRegion(static_cast<jshortArray>(array), index, 1, &v); break; }
                    case 'I': { jint v = static_cast<jint>(reg.raw); env_->SetIntArrayRegion(static_cast<jintArray>(array), index, 1, &v); break; }
                    case 'F': { jfloat v = f32_of(reg.raw); env_->SetFloatArrayRegion(static_cast<jfloatArray>(array), index, 1, &v); break; }
                    case 'J': { jlong v = static_cast<jlong>(reg.raw); env_->SetLongArrayRegion(static_cast<jlongArray>(array), index, 1, &v); break; }
                    case 'D': { jdouble v = f64_of(reg.raw); env_->SetDoubleArrayRegion(static_cast<jdoubleArray>(array), index, 1, &v); break; }
                    default:
                        env_->SetObjectArrayElement(static_cast<jobjectArray>(array), index,
                                                    reg.ref_handle);
                        break;
                }
            }
            if (jni_failed(flow)) {
                env_->DeleteLocalRef(array);
                return flow;
            }
            set_pending_ref(array, static_cast<std::int32_t>(argc),
                            array_component_kind(desc));
            pc_ += 6 + argc;
            return Flow::kContinue;
        }
        default:
            return fail_flow(Status::kInvalidOpcode);
    }
}

Flow Runner::do_field(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    if (env_ == nullptr) return fail_flow(Status::kUnsupported);
    Flow flow;
    const bool is_static = op == SGET || op == SPUT;
    const bool is_get = op == IGET || op == SGET;
    // IGET dst obj field kind / IPUT value obj field kind (8 bytes)
    // SGET dst field kind / SPUT value field kind (7 bytes)
    if (!need(is_static ? 7 : 8)) return fail_flow(Status::kPcOutOfBounds);
    const std::uint8_t value_reg = c[1];
    const std::uint8_t obj_reg = is_static ? 0 : c[2];
    const std::uint32_t field_idx = read_u32_le(c + (is_static ? 2 : 3));
    const std::uint8_t kind = c[is_static ? 6 : 7];
    if (!reg_ok(value_reg) || (!is_static && !reg_ok(obj_reg))) {
        return fail_flow(Status::kRegisterOutOfBounds);
    }
    const container::PoolFieldEntry* field = program_.pools.field_at(field_idx);
    if (field == nullptr) return fail_flow(Status::kInvalidOpcode);
    jobject obj = is_static ? nullptr : frame_.regs[obj_reg].ref_handle;
    if (!is_static && obj == nullptr) {
        return raise("java/lang/NullPointerException", Status::kJniException);
    }
    const char* name = program_.pools.string_at(field->name_str_idx);
    const char* desc = program_.pools.string_at(field->desc_str_idx);
    const runtime::ResolutionHandle& resolved = local_resolve(
        local_key(field_idx, is_static ? kLocalFieldStatic
                                       : kLocalFieldInstance),
        [&] {
            return runtime::resolve_field_cached(
                env_, is_static, type_findclass_name(field->owner_type_idx),
                name, desc);
        });
    if (!resolved) {
        if (jni_failed(flow)) return flow;
        return fail_flow(Status::kInvalidOpcode);
    }
    const jclass cls = resolved.cls();
    const jfieldID fid = resolved.fid();
    // Register slots hold float/double as bit patterns; a put
    // must reinterpret the bits (f32_of/f64_of), never convert
    // the integer numerically -- static_cast<jfloat>(bits) turns
    // e.g. 48.0f into ~1.1e9 and any loop bounded by that field
    // runs to the interpreter step limit.
    std::uint64_t raw = frame_.regs[value_reg].raw;
    jobject ref = frame_.regs[value_reg].ref_handle;
#define FIELD_CASE(KIND, TYPE, GETTER, SETTER, SGETTER, SSETTER, CONVERT, INIT)           \
    case KIND: {                                                                          \
        TYPE v = INIT;                                                                    \
        if (is_get) {                                                                     \
            v = is_static ? env_->SGETTER(cls, fid) : env_->GETTER(obj, fid);             \
            raw = CONVERT;                                                                \
        } else if (is_static) {                                                           \
            env_->SSETTER(cls, fid, v);                                                   \
        } else {                                                                          \
            env_->SETTER(obj, fid, v);                                                    \
        }                                                                                 \
        break;                                                                            \
    }
    switch (kind) {
        FIELD_CASE(shld::value_kind::BOOL, jboolean, GetBooleanField, SetBooleanField,
                   GetStaticBooleanField, SetStaticBooleanField, v & 1u, static_cast<jboolean>(raw & 1u))
        FIELD_CASE(shld::value_kind::BYTE, jbyte, GetByteField, SetByteField,
                   GetStaticByteField, SetStaticByteField,
                   static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                   static_cast<jbyte>(raw))
        FIELD_CASE(shld::value_kind::CHAR, jchar, GetCharField, SetCharField,
                   GetStaticCharField, SetStaticCharField, v, static_cast<jchar>(raw))
        FIELD_CASE(shld::value_kind::SHORT, jshort, GetShortField, SetShortField,
                   GetStaticShortField, SetStaticShortField,
                   static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                   static_cast<jshort>(raw))
        FIELD_CASE(shld::value_kind::INT, jint, GetIntField, SetIntField,
                   GetStaticIntField, SetStaticIntField,
                   static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                   static_cast<jint>(raw))
        FIELD_CASE(shld::value_kind::LONG, jlong, GetLongField, SetLongField,
                   GetStaticLongField, SetStaticLongField, static_cast<std::uint64_t>(v),
                   static_cast<jlong>(raw))
        FIELD_CASE(shld::value_kind::FLOAT, jfloat, GetFloatField, SetFloatField,
                   GetStaticFloatField, SetStaticFloatField, bits_of(v), f32_of(raw))
        FIELD_CASE(shld::value_kind::DOUBLE, jdouble, GetDoubleField, SetDoubleField,
                   GetStaticDoubleField, SetStaticDoubleField, bits_of(v), f64_of(raw))
        case shld::value_kind::OBJ: {
            if (is_get) {
                ref = is_static ? env_->GetStaticObjectField(cls, fid)
                                : env_->GetObjectField(obj, fid);
            } else if (is_static) {
                env_->SetStaticObjectField(cls, fid, ref);
            } else {
                env_->SetObjectField(obj, fid, ref);
            }
            break;
        }
        default:
            return fail_flow(Status::kInvalidOpcode);
    }
#undef FIELD_CASE
    // Primitive Get/Set(Static)Field cannot throw once obj is non-null and
    // fid is validated; keep ExceptionCheck() only for object-typed fields.
    if (kind == shld::value_kind::OBJ && jni_failed(flow)) return flow;
    if (is_get) {
        if (kind == shld::value_kind::OBJ) {
            store_ref(value_reg, ref);
        } else {
            store_scalar(value_reg, raw, kind);
        }
    }
    pc_ += is_static ? 7 : 8;
    return Flow::kContinue;
}

// 32-set x 2-way thread-local polymorphic inline cache for
// invoke-virtual / invoke-interface and invoke-super direct
// dispatch. Virtual/interface slots map (program_id,
// dispatch_idx, loader_gen, recv_cls) to a target VMP method id
// or kPicJniFallback; invoke-super slots map (program_id,
// dispatch_idx | kSuperTag, declaring_class_idx, loader_gen)
// with cls == nullptr. Evicted or stale global refs are deleted
// immediately when env is live; on thread exit the destructor
// pushes remaining global refs onto the process-wide retire
// queue so short-lived worker threads never leak class refs.
constexpr std::uint32_t kPicJniFallback = 0xfffffffeu;
constexpr std::uint32_t kPicSuperTag = 0x80000000u;

struct PicSlot {
    std::uint64_t program_id = 0;
    std::uint32_t dispatch_key = 0;
    std::uint32_t extra_key = 0;
    std::uint64_t loader_gen = 0;
    jclass cls = nullptr;
    std::uint32_t target_vmp_id = kPicJniFallback;
    bool valid = false;
};

struct ThreadPicTable {
    static constexpr std::size_t kSets = 32;
    static constexpr std::size_t kWays = 2;

    PicSlot sets[kSets][kWays];
    std::uint8_t victims[kSets] = {};

    ~ThreadPicTable() {
        for (auto& set : sets) {
            for (PicSlot& slot : set) {
                if (slot.cls != nullptr) {
                    runtime::retire_global_ref(slot.cls);
                    slot.cls = nullptr;
                }
                slot.valid = false;
            }
        }
    }

    static std::size_t set_index(std::uint64_t program_id,
                                 std::uint32_t dispatch_key,
                                 std::uint32_t extra_key) noexcept {
        std::uint64_t h =
            program_id ^
            (static_cast<std::uint64_t>(dispatch_key) * 0x9e3779b97f4a7c15ull) ^
            (static_cast<std::uint64_t>(extra_key) * 0xbf58476d1ce4e5b9ull);
        h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9ull;
        return static_cast<std::size_t>((h ^ (h >> 27)) & (kSets - 1));
    }
};

ThreadPicTable& thread_pic_table() noexcept {
    static thread_local ThreadPicTable table;
    return table;
}

struct ClinitKey {
    std::uint64_t program_id = 0;
    std::uint32_t class_idx = 0;
    bool operator==(const ClinitKey& other) const noexcept {
        return program_id == other.program_id && class_idx == other.class_idx;
    }
};

thread_local InlineList<ClinitKey, 4> g_clinit_in_progress;

bool Runner::invoke_vmp_direct(std::uint8_t op,
                               const container::PoolMethodEntry& method,
                               const container::DispatchSlice& slice,
                               const std::uint8_t* argv, std::size_t argc,
                               const std::uint8_t* kinds, jobject receiver,
                               Flow& flow) noexcept {
    using namespace shld::opcode;
    // Constructors allocate through the JNI path (including
    // the delayed-String flow); they are never direct targets.
    const char* method_name = program_.pools.string_at(method.name_str_idx);
    if (method_name != nullptr && std::strcmp(method_name, "<init>") == 0) {
        return false;
    }
    if (op != INVOKE_STATIC && receiver == nullptr) {
        return false;
    }
    // Validate the argument register file before touching it;
    // malformed calls fall through to the JNI path, which
    // reports the same faults as before.
    {
        std::size_t expected_argc = op == INVOKE_STATIC ? 0 : 1;
        for (std::uint8_t i = 0; i < method.param_count; ++i) {
            expected_argc += (kinds[i] == shld::value_kind::LONG ||
                              kinds[i] == shld::value_kind::DOUBLE)
                                 ? 2
                                 : 1;
        }
        if (argc != expected_argc) {
            return false;
        }
        for (std::size_t i = 0; i < argc; ++i) {
            if (argv[i] >= frame_.reg_count) {
                return false;
            }
        }
    }
    const std::uint32_t dispatch_idx = method.dispatch_idx_plus_1 - 1;
    std::uint32_t target_id = container::DispatchSlice::kNoVmpMethod;

    if (op == INVOKE_STATIC || op == INVOKE_DIRECT) {
        // Exact target: static and direct calls never depend on
        // the receiver's runtime class.
        target_id = slice.exact_owner_vmp_id;
        if (target_id == container::DispatchSlice::kNoVmpMethod) {
            return false;
        }
    } else if (op == INVOKE_SUPER) {
        if ((slice.flags &
             container::DispatchSlice::kDispatchMonomorphicFinal) != 0 &&
            slice.exact_owner_vmp_id !=
                container::DispatchSlice::kNoVmpMethod) {
            target_id = slice.exact_owner_vmp_id;
        } else {
            const std::uint32_t super_key = dispatch_idx | kPicSuperTag;
            const std::uint64_t loader_gen =
                runtime::app_class_loader_generation();
            ThreadPicTable& pic = thread_pic_table();
            const std::size_t set_idx = ThreadPicTable::set_index(
                program_.program_id, super_key, meta_.declaring_class_idx);
            PicSlot* set = pic.sets[set_idx];
            bool resolved = false;
            for (std::size_t w = 0; w < ThreadPicTable::kWays; ++w) {
                PicSlot& slot = set[w];
                if (!slot.valid) continue;
                if (slot.loader_gen != loader_gen && slot.cls != nullptr) {
                    env_->DeleteGlobalRef(slot.cls);
                    slot.cls = nullptr;
                    slot.valid = false;
                    continue;
                }
                if (slot.program_id == program_.program_id &&
                    slot.dispatch_key == super_key &&
                    slot.extra_key == meta_.declaring_class_idx &&
                    slot.loader_gen == loader_gen) {
                    target_id = slot.target_vmp_id;
                    resolved = true;
                    break;
                }
            }
            if (!resolved) {
                runtime::drain_retired_global_refs(env_);
                target_id = kPicJniFallback;
                // Hold by value: subsequent resolve_class()/local_resolve()
                // calls can collide on the same 256-slot thread_local bucket.
                const runtime::ResolutionHandle owner_cls =
                    resolve_class(method.owner_type_idx);
                if (!owner_cls) {
                    if (env_->ExceptionCheck() == JNI_TRUE) {
                        env_->ExceptionClear();
                    }
                    return false;
                }
                bool owner_is_iface = false;
                const runtime::ResolutionHandle is_iface_mid =
                    runtime::resolve_method_cached(
                        env_, false, "java/lang/Class", "isInterface", "()Z");
                if (is_iface_mid) {
                    owner_is_iface =
                        env_->CallBooleanMethodA(
                            owner_cls.cls(), is_iface_mid.mid(), nullptr) ==
                        JNI_TRUE;
                    if (env_->ExceptionCheck() == JNI_TRUE) {
                        env_->ExceptionClear();
                        owner_is_iface = false;
                    }
                }
                if (owner_is_iface) {
                    target_id =
                        slice.exact_owner_vmp_id !=
                                container::DispatchSlice::kNoVmpMethod
                            ? slice.exact_owner_vmp_id
                            : kPicJniFallback;
                } else {
                    const runtime::ResolutionHandle declaring_cls =
                        resolve_class(meta_.declaring_class_idx);
                    if (!declaring_cls) {
                        if (env_->ExceptionCheck() == JNI_TRUE) {
                            env_->ExceptionClear();
                        }
                        return false;
                    }
                    jclass super_cls = env_->GetSuperclass(declaring_cls.cls());
                    if (env_->ExceptionCheck() == JNI_TRUE) {
                        env_->ExceptionClear();
                    }
                    if (super_cls != nullptr) {
                        if (env_->IsSameObject(super_cls, owner_cls.cls()) ==
                            JNI_TRUE) {
                            target_id =
                                slice.exact_owner_vmp_id !=
                                        container::DispatchSlice::kNoVmpMethod
                                    ? slice.exact_owner_vmp_id
                                    : kPicJniFallback;
                        } else {
                            for (std::uint32_t i = 0; i < slice.entry_len;
                                 ++i) {
                                const container::DispatchEntry& entry =
                                    program_.dispatch
                                        .entries[slice.entries_start + i];
                                const runtime::ResolutionHandle& entry_cls =
                                    resolve_class(entry.receiver_type_idx);
                                const bool match =
                                    entry_cls &&
                                    env_->IsSameObject(super_cls,
                                                       entry_cls.cls()) ==
                                        JNI_TRUE;
                                if (env_->ExceptionCheck() == JNI_TRUE) {
                                    env_->ExceptionClear();
                                }
                                if (match) {
                                    target_id = entry.target_vmp_id;
                                    break;
                                }
                            }
                        }
                        env_->DeleteLocalRef(super_cls);
                    }
                }
                const std::uint8_t way =
                    pic.victims[set_idx]++ & (ThreadPicTable::kWays - 1);
                PicSlot& victim = set[way];
                if (victim.cls != nullptr) {
                    env_->DeleteGlobalRef(victim.cls);
                    victim.cls = nullptr;
                }
                victim.program_id = program_.program_id;
                victim.dispatch_key = super_key;
                victim.extra_key = meta_.declaring_class_idx;
                victim.loader_gen = loader_gen;
                victim.target_vmp_id = target_id;
                victim.valid = true;
            }
            if (target_id == kPicJniFallback) {
                return false;
            }
        }
    } else {
        // INVOKE_VIRTUAL / INVOKE_INTERFACE; receiver was
        // null-checked by do_invoke.
        if ((slice.flags &
             container::DispatchSlice::kDispatchMonomorphicFinal) != 0 &&
            slice.exact_owner_vmp_id !=
                container::DispatchSlice::kNoVmpMethod) {
            target_id = slice.exact_owner_vmp_id;
        } else {
            const std::uint64_t loader_gen =
                runtime::app_class_loader_generation();
            jclass recv_cls = env_->GetObjectClass(receiver);
            if (recv_cls == nullptr) {
                if (jni_failed(flow)) return true;
                return false;
            }
            ThreadPicTable& pic = thread_pic_table();
            const std::size_t set_idx = ThreadPicTable::set_index(
                program_.program_id, dispatch_idx, 0);
            PicSlot* set = pic.sets[set_idx];
            bool resolved = false;
            for (std::size_t w = 0; w < ThreadPicTable::kWays; ++w) {
                PicSlot& slot = set[w];
                if (!slot.valid) continue;
                if (slot.loader_gen != loader_gen) {
                    if (slot.cls != nullptr) {
                        env_->DeleteGlobalRef(slot.cls);
                        slot.cls = nullptr;
                    }
                    slot.valid = false;
                    continue;
                }
                if (slot.program_id == program_.program_id &&
                    slot.dispatch_key == dispatch_idx &&
                    slot.extra_key == 0 &&
                    env_->IsSameObject(recv_cls, slot.cls) == JNI_TRUE) {
                    target_id = slot.target_vmp_id;
                    resolved = true;
                    break;
                }
            }
            if (!resolved) {
                runtime::drain_retired_global_refs(env_);
                target_id = kPicJniFallback;
                for (std::uint32_t i = 0; i < slice.entry_len; ++i) {
                    const container::DispatchEntry& entry =
                        program_.dispatch
                            .entries[slice.entries_start + i];
                    const runtime::ResolutionHandle& entry_cls =
                        resolve_class(entry.receiver_type_idx);
                    const bool match =
                        entry_cls &&
                        env_->IsSameObject(recv_cls, entry_cls.cls()) ==
                            JNI_TRUE;
                    if (env_->ExceptionCheck() == JNI_TRUE) {
                        // An entry class that cannot load cannot
                        // be the receiver's class; clear and keep
                        // scanning rather than poisoning the call.
                        env_->ExceptionClear();
                    }
                    if (match) {
                        target_id = entry.target_vmp_id;
                        break;
                    }
                }
                const std::uint8_t way =
                    pic.victims[set_idx]++ & (ThreadPicTable::kWays - 1);
                PicSlot& victim = set[way];
                if (victim.cls != nullptr) {
                    env_->DeleteGlobalRef(victim.cls);
                }
                victim.program_id = program_.program_id;
                victim.dispatch_key = dispatch_idx;
                victim.extra_key = 0;
                victim.loader_gen = loader_gen;
                victim.cls = static_cast<jclass>(env_->NewGlobalRef(recv_cls));
                victim.target_vmp_id = target_id;
                victim.valid = victim.cls != nullptr;
            }
            env_->DeleteLocalRef(recv_cls);
            if (target_id == kPicJniFallback) {
                return false;
            }
        }
    }

    const container::MethodMeta* target =
        program_.methods.find_method(target_id);
    if (target == nullptr || target->param_count != method.param_count ||
        target->ret_kind != method.ret_kind ||
        target->is_static() != (op == INVOKE_STATIC) ||
        target->registers_size > container::kMaxVmpRegisters ||
        target->ins_size > target->registers_size ||
        target->param_kinds_rel_off + target->param_count >
            program_.methods.param_kinds.size()) {
        // Inconsistent table: the JNI path follows the pool
        // signature, which is the Java-visible contract.
        return false;
    }
    {
        std::size_t required = target->is_static() ? 0 : 1;
        for (std::uint8_t i = 0; i < target->param_count; ++i) {
            const std::uint8_t kind =
                program_.methods
                    .param_kinds[target->param_kinds_rel_off + i];
            if (kind != kinds[i]) {
                return false;
            }
            required += (kind == shld::value_kind::LONG ||
                         kind == shld::value_kind::DOUBLE)
                            ? 2
                            : 1;
        }
        if (required > target->ins_size) {
            return false;
        }
    }

    if (op == INVOKE_STATIC) {
        // First direct static call initializes the declaring
        // class through JNI resolution (GetStaticMethodID runs
        // <clinit>); the bitmap then makes later calls JNI-free.
        // A re-entrant static call from inside <clinit> on the
        // same thread must not publish clinit_done before the
        // outermost <clinit> finishes, and a failed initialization
        // leaves the bit clear so the next call retries.
        const std::uint32_t class_idx = target->declaring_class_idx;
        const bool initialized =
            program_.clinit_done != nullptr &&
            class_idx < program_.clinit_done_size &&
            program_.clinit_done[class_idx].load(
                std::memory_order_acquire) != 0;
        if (!initialized) {
            const ClinitKey key{program_.program_id, class_idx};
            const bool reentrant = g_clinit_in_progress.contains(key);
            struct ClinitGuard {
                ClinitKey key;
                bool active = false;
                ~ClinitGuard() {
                    if (active) g_clinit_in_progress.remove_value(key);
                }
            } clinit_guard{key, !reentrant};
            if (!reentrant) {
                g_clinit_in_progress.push_back(key);
            }
            const runtime::ResolutionHandle resolved =
                runtime::resolve_method_cached(
                    env_, true, type_findclass_name(class_idx),
                    program_.pools.string_at(method.name_str_idx),
                    program_.pools.string_at(method.desc_str_idx));
            if (!resolved) {
                if (jni_failed(flow)) return true;
                return false;
            }
            if (!reentrant && program_.clinit_done != nullptr &&
                class_idx < program_.clinit_done_size) {
                program_.clinit_done[class_idx].store(
                    1, std::memory_order_release);
            }
        }
    }

    // Build the child frame in the arena: scalars copy raw,
    // references borrow the parent frame's handles (with array
    // metadata), so steady-state direct calls pay no JNI at all.
    Frame child_frame;
    child_frame.init(target->registers_size);
    std::size_t reg_idx = target->registers_size - target->ins_size;
    std::uint16_t receiver_slot = Frame::kNoSlot;
    if (!target->is_static()) {
        child_frame.store_ref(env_, static_cast<std::uint8_t>(reg_idx),
                              receiver, 0, /*borrowed=*/true);
        receiver_slot = child_frame.regs[reg_idx].ref_slot;
        ++reg_idx;
    }
    std::size_t slot = target->is_static() ? 0 : 1;
    for (std::uint8_t i = 0; i < target->param_count; ++i) {
        const std::uint8_t kind = kinds[i];
        const VReg& arg = frame_.regs[argv[slot]];
        if (kind == shld::value_kind::OBJ) {
            std::int32_t array_len = -1;
            std::uint8_t array_elem_kind = 0xffu;
            if (arg.ref_slot != Frame::kNoSlot) {
                array_len = frame_.refs[arg.ref_slot].array_len;
                array_elem_kind = frame_.refs[arg.ref_slot].array_elem_kind;
            }
            child_frame.store_ref(env_, static_cast<std::uint8_t>(reg_idx),
                                  arg.ref_handle, 0, /*borrowed=*/true,
                                  array_len, array_elem_kind);
            ++slot;
            ++reg_idx;
        } else {
            child_frame.regs[reg_idx].set_raw(
                normalize_scalar(arg.raw, kind), kind);
            const bool wide = kind == shld::value_kind::LONG ||
                              kind == shld::value_kind::DOUBLE;
            slot += wide ? 2 : 1;
            reg_idx += wide ? 2 : 1;
        }
    }

    ExecuteResult child_result;
    Status child_status;
    {
        Runner child(program_, *target, child_frame, env_, max_steps_,
                     child_result, /*nested=*/true);
        if (target->is_synchronized()) {
            // The stub ART would lock around is bypassed, so the
            // child frame takes the monitor itself; frame finish
            // releases it on every exit path.
            jobject lock_obj = receiver;
            std::uint16_t lock_slot = receiver_slot;
            if (target->is_static()) {
                const runtime::ResolutionHandle& cls =
                    resolve_class(target->declaring_class_idx);
                lock_obj = cls ? cls.cls() : nullptr;
                if (lock_obj != nullptr && child_frame.free_slots > 4) {
                    lock_slot = child_frame.acquire_slot(
                        env_, lock_obj, /*borrowed=*/true);
                } else {
                    lock_slot = Frame::kNoSlot;
                }
            }
            if (lock_obj == nullptr) {
                if (jni_failed(flow)) return true;
                flow = fail_flow(Status::kInvalidOpcode);
                return true;
            }
            if (env_->MonitorEnter(lock_obj) != 0) {
                if (lock_slot != Frame::kNoSlot &&
                    target->is_static()) {
                    child_frame.unpin(env_, lock_slot);
                }
                if (jni_failed(flow)) return true;
                flow = fail_flow(Status::kJniException);
                return true;
            }
            if (lock_slot != Frame::kNoSlot &&
                (target->is_static() || child_frame.free_slots > 4)) {
                if (!target->is_static()) {
                    child_frame.pin(lock_slot);
                }
                child_frame.monitors.push_back(
                    Frame::HeldMonitor{lock_slot, nullptr});
            } else {
                if (lock_slot != Frame::kNoSlot && target->is_static()) {
                    child_frame.unpin(env_, lock_slot);
                }
                child_frame.monitors.push_back(
                    Frame::HeldMonitor{Frame::kNoSlot,
                                       env_->NewLocalRef(lock_obj)});
            }
        }
        child_status = child.run();
    }

    if (child_status == Status::kOk) {
        if (method.ret_kind == shld::value_kind::OBJ) {
            set_pending_ref(child_result.obj_value);
        } else if (method.ret_kind == shld::value_kind::VOID) {
            set_pending_scalar(0, shld::value_kind::VOID);
        } else {
            set_pending_scalar(
                normalize_scalar(child_result.i64_value, method.ret_kind),
                method.ret_kind);
        }
        pc_ += 6 + argc;
        flow = Flow::kContinue;
        return true;
    }
    if (child_result.unhandled_exception != nullptr) {
        jobject exc = child_result.unhandled_exception;
        const std::uint16_t exc_slot =
            frame_.acquire_slot(env_, exc, /*borrowed=*/false);
        flow = route_exception(exc, exc_slot, Status::kJniException);
        return true;
    }
    if (jni_failed(flow)) {
        return true;
    }
    flow = fail_flow(child_status);
    if (child_result.fault_opcode >= 0) {
        result_.fault_opcode = child_result.fault_opcode;
        result_.fault_pc = child_result.fault_pc;
        result_.fault_register = child_result.fault_register;
        result_.fault_frame_size = child_result.fault_frame_size;
    }
    return true;
}

Flow Runner::do_invoke(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    if (env_ == nullptr) return fail_flow(Status::kUnsupported);
    Flow flow;
    if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
    const std::uint32_t method_idx = read_u32_le(c + 1);
    const std::size_t argc = c[5];
    if (!need(6 + argc)) return fail_flow(Status::kPcOutOfBounds);
    const std::uint8_t* argv = c + 6;
    const container::PoolMethodEntry* method = program_.pools.method_at(method_idx);
    if (method == nullptr) return fail_flow(Status::kInvalidOpcode);
    const std::uint8_t* kinds = program_.pools.method_param_kinds(*method);
    if (kinds == nullptr) return fail_flow(Status::kInvalidOpcode);
    const bool is_static = op == INVOKE_STATIC;
    jobject receiver = nullptr;
    std::uint32_t receiver_alias = 0;
    if (!is_static) {
        if (argc == 0) return fail_flow(Status::kInvalidOpcode);
        if (!reg_ok(argv[0])) return fail_flow(Status::kRegisterOutOfBounds);
        receiver = frame_.regs[argv[0]].ref_handle;
        receiver_alias = frame_.regs[argv[0]].alias_id;
        if (receiver == nullptr &&
            !(frame_.has_uninit_flow && receiver_alias != 0 &&
              frame_.uninit_strings.contains(receiver_alias))) {
            return raise("java/lang/NullPointerException", Status::kJniException);
        }
    }
    // VMP -> VMP direct dispatch when the pool reference has a
    // dispatch slice; a false return falls through to JNI.
    if (method->dispatch_idx_plus_1 > 0 &&
        method->dispatch_idx_plus_1 <= program_.dispatch.slices.size()) {
        Flow direct_flow;
        if (invoke_vmp_direct(
                op, *method,
                program_.dispatch
                    .slices[method->dispatch_idx_plus_1 - 1],
                argv, argc, kinds, receiver, direct_flow)) {
            refresh_cache_tokens();
            return direct_flow;
        }
        refresh_cache_tokens();
    }

    // Fast path for hot non-static 0-arg and 1-arg (int/Object) JNI calls
    // (e.g. collection/iterator loops). Bypasses ArgBuffer setup and the
    // general multi-slot build_args() loop by passing nullptr or a single
    // stack jvalue directly to Call*MethodA.
    if (!is_static && op != INVOKE_SUPER && receiver != nullptr) {
        const std::uint8_t param_count = method->param_count;
        const std::uint8_t ret = method->ret_kind;
        const bool is_zero_arg =
            param_count == 0 && argc == 1 &&
            (ret == shld::value_kind::VOID || ret == shld::value_kind::BOOL ||
             ret == shld::value_kind::INT || ret == shld::value_kind::OBJ);
        const bool is_one_int_arg =
            param_count == 1 && argc == 2 &&
            kinds[0] == shld::value_kind::INT &&
            (ret == shld::value_kind::OBJ || ret == shld::value_kind::INT) &&
            reg_ok(argv[1]);
        const bool is_one_obj_arg =
            param_count == 1 && argc == 2 &&
            kinds[0] == shld::value_kind::OBJ &&
            (ret == shld::value_kind::BOOL || ret == shld::value_kind::VOID) &&
            reg_ok(argv[1]);
        if (is_zero_arg || is_one_int_arg || is_one_obj_arg) {
            const char* name = program_.pools.string_at(method->name_str_idx);
            const bool is_direct = op == INVOKE_DIRECT;
            const bool is_ctor =
                is_direct && name != nullptr && name[0] == '<' &&
                std::strcmp(name, "<init>") == 0;
            if (!is_ctor) {
                const char* desc =
                    program_.pools.string_at(method->desc_str_idx);
                const char* owner_name =
                    type_findclass_name(method->owner_type_idx);
                const runtime::ResolutionHandle& resolved = local_resolve(
                    local_key(method_idx, kLocalMethodInstance), [&] {
                        return runtime::resolve_method_cached(
                            env_, false, owner_name, name, desc);
                    });
                if (!resolved) {
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kInvalidOpcode);
                }
                jvalue arg0{};
                const jvalue* argv_j = nullptr;
                if (is_one_int_arg) {
                    arg0.i = frame_.regs[argv[1]].as_i32();
                    argv_j = &arg0;
                } else if (is_one_obj_arg) {
                    arg0.l = frame_.regs[argv[1]].ref_handle;
                    argv_j = &arg0;
                }
                const jclass cls = resolved.cls();
                const jmethodID mid = resolved.mid();
                std::uint64_t raw = 0;
                jobject ref = nullptr;
                switch (ret) {
                    case shld::value_kind::VOID:
                        if (is_direct) {
                            env_->CallNonvirtualVoidMethodA(receiver, cls, mid,
                                                            argv_j);
                        } else {
                            env_->CallVoidMethodA(receiver, mid, argv_j);
                        }
                        break;
                    case shld::value_kind::BOOL: {
                        const jboolean v =
                            is_direct
                                ? env_->CallNonvirtualBooleanMethodA(
                                      receiver, cls, mid, argv_j)
                                : env_->CallBooleanMethodA(receiver, mid,
                                                           argv_j);
                        raw = v & 1u;
                        break;
                    }
                    case shld::value_kind::INT: {
                        const jint v =
                            is_direct
                                ? env_->CallNonvirtualIntMethodA(
                                      receiver, cls, mid, argv_j)
                                : env_->CallIntMethodA(receiver, mid, argv_j);
                        raw = static_cast<std::uint64_t>(
                            static_cast<std::int64_t>(v));
                        break;
                    }
                    case shld::value_kind::OBJ:
                        ref = is_direct
                                  ? env_->CallNonvirtualObjectMethodA(
                                        receiver, cls, mid, argv_j)
                                  : env_->CallObjectMethodA(receiver, mid,
                                                            argv_j);
                        break;
                    default:
                        return fail_flow(Status::kInvalidOpcode);
                }
                refresh_cache_tokens();
                if (jni_failed(flow)) {
                    if (ref != nullptr) env_->DeleteLocalRef(ref);
                    return flow;
                }
                if (ret == shld::value_kind::OBJ) {
                    set_pending_ref(ref);
                } else {
                    set_pending_scalar(raw, ret);
                }
                pc_ += 6 + argc;
                return Flow::kContinue;
            }
        }
    }

    ArgBuffer args;
    args.prepare(method->param_count);
    if (!build_args(argv, argc, is_static ? 0 : 1, kinds, method->param_count,
                    args.data)) {
        return fail_flow(result_.fault_register >= 0 ? Status::kRegisterOutOfBounds
                                                      : Status::kInvalidOpcode);
    }
    const char* name = program_.pools.string_at(method->name_str_idx);
    const char* desc = program_.pools.string_at(method->desc_str_idx);

    // Delayed String construction (§4): <init> on an uninitialized
    // String slot creates the instance and backfills alias slots.
    if (op == INVOKE_DIRECT && receiver == nullptr && receiver_alias != 0 &&
        frame_.has_uninit_flow &&
        frame_.uninit_strings.contains(receiver_alias)) {
        const runtime::ResolutionHandle& ctor = local_resolve(
            local_key(method_idx, kLocalMethodInstance), [&] {
                return runtime::resolve_method_cached(
                    env_, false, type_findclass_name(method->owner_type_idx),
                    name, desc);
            });
        if (!ctor) {
            if (jni_failed(flow)) return flow;
            return fail_flow(Status::kInvalidOpcode);
        }
        jobject obj = env_->NewObjectA(
            ctor.cls(), ctor.mid(),
            method->param_count == 0 ? nullptr : args.data);
        refresh_cache_tokens();
        if (jni_failed(flow)) return flow;
        frame_.uninit_strings.remove_value(receiver_alias);
        // All alias registers share one slot owning the new
        // instance; the pin count tracks the alias registers.
        const std::uint16_t slot = frame_.acquire_slot(env_, obj, false);
        bool first = true;
        for (std::size_t i = 0; i < frame_.reg_count; ++i) {
            VReg& reg = frame_.regs[i];
            if (reg.is_ref && reg.alias_id == receiver_alias) {
                frame_.release_reg(env_, reg);
                if (!first) frame_.pin(slot);
                first = false;
                reg.set_ref(obj, receiver_alias, slot);
            }
        }
        if (first) {
            // No alias register survived; drop the instance.
            frame_.unpin(env_, slot);
        }
        set_pending_scalar(0, shld::value_kind::VOID);
        pc_ += 6 + argc;
        return Flow::kContinue;
    }

    // Resolution goes through the process-wide cache, keyed by
    // owner/name/descriptor and call shape. invoke-super is the
    // exception: DEX super dispatch starts at the superclass of
    // the declaring class of the executing method, not at the
    // reference owner, so its cache key also carries the
    // declaring class (see resolve_super_method_cached). When
    // declaring-class metadata is missing, owner resolution is
    // exactly the previous fallback.
    const char* owner_name = type_findclass_name(method->owner_type_idx);
    // Bypass ThreadLocalCache for INVOKE_SUPER because its key must include
    // meta_.declaring_class_idx; the global cache already keys on declaring_name.
    runtime::ResolutionHandle super_resolved;
    const runtime::ResolutionHandle* resolved_ptr = nullptr;
    if (op == INVOKE_SUPER) {
        const char* declaring_name =
            type_findclass_name(meta_.declaring_class_idx);
        super_resolved =
            declaring_name != nullptr
                ? runtime::resolve_super_method_cached(
                      env_, declaring_name, owner_name, name, desc)
                : runtime::resolve_method_cached(env_, false, owner_name, name,
                                                 desc);
        refresh_cache_tokens();
        resolved_ptr = &super_resolved;
    } else {
        const std::uint32_t local_kind =
            is_static ? kLocalMethodStatic : kLocalMethodInstance;
        resolved_ptr = &local_resolve(local_key(method_idx, local_kind), [&] {
            return runtime::resolve_method_cached(env_, is_static, owner_name,
                                                  name, desc);
        });
    }
    const runtime::ResolutionHandle& resolved = *resolved_ptr;
    if (!resolved) {
        if (jni_failed(flow)) return flow;
        return fail_flow(Status::kInvalidOpcode);
    }
    const jclass cls = resolved.cls();
    const jclass dispatch_cls = cls;
    const jmethodID mid = resolved.mid();
    const jvalue* argv_j = method->param_count == 0 ? nullptr : args.data;
    const std::uint8_t ret = method->ret_kind;
    std::uint64_t raw = 0;
    jobject ref = nullptr;
#define CALL_CASE(KIND, TYPE, VIRTUAL, STATIC, NONVIRTUAL, CONVERT)                       \
    case KIND: {                                                                          \
        TYPE v{};                                                                         \
        if (is_static) v = env_->STATIC(cls, mid, argv_j);                                \
        else if (op == INVOKE_DIRECT || op == INVOKE_SUPER)                               \
            v = env_->NONVIRTUAL(receiver, dispatch_cls, mid, argv_j);                             \
        else v = env_->VIRTUAL(receiver, mid, argv_j);                                   \
        raw = CONVERT;                                                                    \
        break;                                                                            \
    }
    switch (ret) {
        case shld::value_kind::VOID: {
            if (is_static) env_->CallStaticVoidMethodA(cls, mid, argv_j);
            else if (op == INVOKE_DIRECT || op == INVOKE_SUPER)
                env_->CallNonvirtualVoidMethodA(receiver, dispatch_cls, mid, argv_j);
            else env_->CallVoidMethodA(receiver, mid, argv_j);
            break;
        }
        CALL_CASE(shld::value_kind::BOOL, jboolean, CallBooleanMethodA,
                  CallStaticBooleanMethodA, CallNonvirtualBooleanMethodA, v & 1u)
        CALL_CASE(shld::value_kind::BYTE, jbyte, CallByteMethodA, CallStaticByteMethodA,
                  CallNonvirtualByteMethodA,
                  static_cast<std::uint64_t>(static_cast<std::int64_t>(v)))
        CALL_CASE(shld::value_kind::CHAR, jchar, CallCharMethodA, CallStaticCharMethodA,
                  CallNonvirtualCharMethodA, v)
        CALL_CASE(shld::value_kind::SHORT, jshort, CallShortMethodA,
                  CallStaticShortMethodA, CallNonvirtualShortMethodA,
                  static_cast<std::uint64_t>(static_cast<std::int64_t>(v)))
        CALL_CASE(shld::value_kind::INT, jint, CallIntMethodA, CallStaticIntMethodA,
                  CallNonvirtualIntMethodA,
                  static_cast<std::uint64_t>(static_cast<std::int64_t>(v)))
        CALL_CASE(shld::value_kind::LONG, jlong, CallLongMethodA, CallStaticLongMethodA,
                  CallNonvirtualLongMethodA, static_cast<std::uint64_t>(v))
        CALL_CASE(shld::value_kind::FLOAT, jfloat, CallFloatMethodA,
                  CallStaticFloatMethodA, CallNonvirtualFloatMethodA, bits_of(v))
        CALL_CASE(shld::value_kind::DOUBLE, jdouble, CallDoubleMethodA,
                  CallStaticDoubleMethodA, CallNonvirtualDoubleMethodA, bits_of(v))
        case shld::value_kind::OBJ: {
            if (is_static) ref = env_->CallStaticObjectMethodA(cls, mid, argv_j);
            else if (op == INVOKE_DIRECT || op == INVOKE_SUPER)
                ref = env_->CallNonvirtualObjectMethodA(receiver, dispatch_cls, mid, argv_j);
            else ref = env_->CallObjectMethodA(receiver, mid, argv_j);
            break;
        }
        default:
            return fail_flow(Status::kInvalidOpcode);
    }
#undef CALL_CASE
    refresh_cache_tokens();
    if (jni_failed(flow)) {
        if (ref != nullptr) env_->DeleteLocalRef(ref);
        return flow;
    }
    if (ret == shld::value_kind::OBJ) {
        set_pending_ref(ref);
    } else {
        set_pending_scalar(raw, ret);
    }
    pc_ += 6 + argc;
    return Flow::kContinue;
}

void throw_runtime_exception(JNIEnv* env, const char* message) noexcept {
    if (env == nullptr || env->ExceptionCheck() == JNI_TRUE) {
        return;
    }
    jclass exc_cls = env->FindClass("java/lang/RuntimeException");
    if (exc_cls != nullptr) {
        env->ThrowNew(exc_cls, message);
        env->DeleteLocalRef(exc_cls);
    }
}

}  // namespace

Status VmpInterpreter::execute(const container::VmpProgram& program,
                               std::uint32_t method_id,
                               const std::int32_t* args,
                               std::size_t arg_count,
                               ExecuteResult& result,
                               JNIEnv* env,
                               std::size_t max_steps) const noexcept {
    const container::MethodMeta* meta = program.methods.find_method(method_id);
    if (meta == nullptr) {
        result.status = Status::kInvalidMethod;
        return result.status;
    }
    if (meta->registers_size > container::kMaxVmpRegisters ||
        meta->ins_size > meta->registers_size) {
        result.status = Status::kInvalidMethod;
        return result.status;
    }
    if (arg_count > 0 && args == nullptr) {
        result.status = Status::kInvalidArgument;
        return result.status;
    }
    const std::size_t start_reg = meta->registers_size - meta->ins_size;
    if (arg_count > meta->ins_size || start_reg + arg_count > meta->registers_size) {
        result.status = Status::kRegisterOutOfBounds;
        return result.status;
    }
    Frame frame;
    frame.init(meta->registers_size);
    for (std::size_t i = 0; i < arg_count; ++i) {
        frame.regs[start_reg + i].set_i32(args[i]);
    }
    Runner runner(program, *meta, frame, env, max_steps, result);
    return runner.run();
}

Status VmpInterpreter::execute_jni(JNIEnv* env,
                                   const container::VmpProgram& program,
                                   std::uint32_t method_id,
                                   jobject thiz,
                                   jobjectArray args,
                                   ExecuteResult& result,
                                   std::size_t max_steps) const noexcept {
    if (env == nullptr) {
        result.status = Status::kInvalidArgument;
        return result.status;
    }
    const container::MethodMeta* meta = program.methods.find_method(method_id);
    if (meta == nullptr || meta->registers_size > container::kMaxVmpRegisters ||
        meta->ins_size > meta->registers_size) {
        result.status = Status::kInvalidMethod;
        throw_runtime_exception(env, status_to_string(result.status));
        return result.status;
    }
    // Parameter slots (this + params, wide = 2) must fit the
    // declared input area; the host validator enforces the same
    // invariant before emission.
    {
        std::size_t required = meta->is_static() ? 0 : 1;
        bool kinds_ok = meta->param_kinds_rel_off + meta->param_count <=
                        program.methods.param_kinds.size();
        if (kinds_ok) {
            for (std::uint8_t i = 0; i < meta->param_count; ++i) {
                const std::uint8_t kind =
                    program.methods.param_kinds[meta->param_kinds_rel_off + i];
                required += (kind == shld::value_kind::LONG ||
                             kind == shld::value_kind::DOUBLE)
                                ? 2
                                : 1;
            }
        }
        if (!kinds_ok || required > meta->ins_size) {
            result.status = Status::kInvalidMethod;
            throw_runtime_exception(env, status_to_string(result.status));
            return result.status;
        }
    }
    Frame frame;
    frame.init(meta->registers_size);
    std::size_t reg_idx = meta->registers_size - meta->ins_size;
    auto fail = [&](Status status, const char* message) {
        result.status = status;
        throw_runtime_exception(env, message);
        // Release refs already placed in the frame.
        Runner cleanup(program, *meta, frame, env, 0, result);
        return status;
    };
    if (!meta->is_static()) {
        if (reg_idx >= frame.reg_count) {
            result.fault_register = static_cast<std::int32_t>(reg_idx);
            result.fault_frame_size = frame.reg_count;
            return fail(Status::kRegisterOutOfBounds, "receiver slot out of bounds");
        }
        // Borrowed: the caller's reference outlives the frame,
        // so no NewLocalRef/DeleteLocalRef pair is paid here.
        frame.store_ref(env, static_cast<std::uint8_t>(reg_idx), thiz,
                        0, /*borrowed=*/true);
        ++reg_idx;
    }
    if (meta->param_count > 0) {
        if (args == nullptr ||
            env->GetArrayLength(args) < static_cast<jsize>(meta->param_count) ||
            meta->param_kinds_rel_off + meta->param_count >
                program.methods.param_kinds.size()) {
            return fail(Status::kInvalidArgument, "argument array too short");
        }
        struct Unbox {
            const char* wrapper;
            const char* method;
            const char* sig;
        };
        struct UnboxCache {
            std::uint64_t loader_gen = ~std::uint64_t{0};
            runtime::ResolutionHandle by_kind[10];
        };
        thread_local UnboxCache unbox_cache;
        const std::uint64_t loader_gen =
            runtime::app_class_loader_generation();
        if (unbox_cache.loader_gen != loader_gen) {
            unbox_cache = UnboxCache();
            unbox_cache.loader_gen = loader_gen;
        }
        static const Unbox kUnbox[] = {
            {nullptr, nullptr, nullptr},                       // OBJ
            {"java/lang/Boolean", "booleanValue", "()Z"},      // BOOL
            {"java/lang/Byte", "byteValue", "()B"},            // BYTE
            {"java/lang/Character", "charValue", "()C"},       // CHAR
            {"java/lang/Short", "shortValue", "()S"},          // SHORT
            {"java/lang/Integer", "intValue", "()I"},          // INT
            {"java/lang/Long", "longValue", "()J"},            // LONG
            {"java/lang/Float", "floatValue", "()F"},          // FLOAT
            {"java/lang/Double", "doubleValue", "()D"},        // DOUBLE
            {nullptr, nullptr, nullptr},                       // VOID
        };
        for (std::uint8_t i = 0; i < meta->param_count; ++i) {
            const std::uint8_t kind =
                program.methods.param_kinds[meta->param_kinds_rel_off + i];
            const bool wide = kind == shld::value_kind::LONG ||
                              kind == shld::value_kind::DOUBLE;
            if (reg_idx + (wide ? 2 : 1) > frame.reg_count || kind > shld::value_kind::DOUBLE) {
                result.fault_register = static_cast<std::int32_t>(reg_idx);
                result.fault_frame_size = frame.reg_count;
                return fail(Status::kRegisterOutOfBounds, "parameter slot out of bounds");
            }
            jobject boxed = env->GetObjectArrayElement(args, static_cast<jsize>(i));
            if (env->ExceptionCheck() == JNI_TRUE) {
                if (boxed != nullptr) env->DeleteLocalRef(boxed);
                result.status = Status::kJniException;
                Runner cleanup(program, *meta, frame, env, 0, result);
                return result.status;
            }
            if (kind == shld::value_kind::OBJ) {
                // GetObjectArrayElement minted this local
                // reference; the frame slot owns it now.
                frame.store_ref(env, static_cast<std::uint8_t>(reg_idx),
                                boxed);
                ++reg_idx;
                continue;
            }
            if (boxed == nullptr) {
                return fail(Status::kInvalidArgument, "null boxed primitive argument");
            }
            const Unbox& unbox = kUnbox[kind];
            // Unbox method IDs are cached per thread by value
            // kind, validated against the loader generation:
            // after the first call per kind the entry path pays
            // neither FindClass + GetMethodID nor a global-cache
            // lookup per argument. The handles keep the wrapper
            // classes alive; a loader change re-resolves.
            runtime::ResolutionHandle& unbox_slot =
                unbox_cache.by_kind[kind];
            if (!unbox_slot) {
                unbox_slot = runtime::resolve_method_cached(
                    env, false, unbox.wrapper, unbox.method, unbox.sig);
            }
            const jmethodID mid = unbox_slot.mid();
            if (mid == nullptr || env->ExceptionCheck() == JNI_TRUE) {
                env->DeleteLocalRef(boxed);
                result.status = Status::kJniException;
                Runner cleanup(program, *meta, frame, env, 0, result);
                return result.status;
            }
            std::uint64_t raw = 0;
            switch (kind) {
                case shld::value_kind::BOOL:
                    raw = env->CallBooleanMethodA(boxed, mid, nullptr) & 1u;
                    break;
                case shld::value_kind::BYTE:
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(
                        env->CallByteMethodA(boxed, mid, nullptr)));
                    break;
                case shld::value_kind::CHAR:
                    raw = env->CallCharMethodA(boxed, mid, nullptr);
                    break;
                case shld::value_kind::SHORT:
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(
                        env->CallShortMethodA(boxed, mid, nullptr)));
                    break;
                case shld::value_kind::INT:
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(
                        env->CallIntMethodA(boxed, mid, nullptr)));
                    break;
                case shld::value_kind::LONG:
                    raw = static_cast<std::uint64_t>(env->CallLongMethodA(boxed, mid, nullptr));
                    break;
                case shld::value_kind::FLOAT:
                    raw = bits_of(env->CallFloatMethodA(boxed, mid, nullptr));
                    break;
                default:  // DOUBLE
                    raw = bits_of(env->CallDoubleMethodA(boxed, mid, nullptr));
                    break;
            }
            env->DeleteLocalRef(boxed);
            if (env->ExceptionCheck() == JNI_TRUE) {
                result.status = Status::kJniException;
                Runner cleanup(program, *meta, frame, env, 0, result);
                return result.status;
            }
            frame.regs[reg_idx].set_raw(raw, kind);
            reg_idx += wide ? 2 : 1;
        }
    }
    result.fault_method_id = method_id;
    Runner runner(program, *meta, frame, env, max_steps, result);
    const Status exec_status = runner.run();
    if (exec_status != Status::kOk && env->ExceptionCheck() != JNI_TRUE) {
        char message[224];
        if (result.fault_opcode >= 0) {
            std::snprintf(message, sizeof(message),
                          "%s (method=%u pc=%zu opcode=0x%02x reg=%d regs=%zu native=%s)",
                          status_to_string(exec_status), method_id,
                          result.fault_pc,
                          static_cast<unsigned>(result.fault_opcode),
                          result.fault_register, result.fault_frame_size,
                          kNativeAbiMarker);
        } else {
            std::snprintf(message, sizeof(message), "%s (method=%u native=%s)",
                          status_to_string(exec_status), method_id,
                          kNativeAbiMarker);
        }
        throw_runtime_exception(env, message);
    }
    return exec_status;
}


namespace {


struct EntryArgs {
    // Register entry: scalar slots plus two borrowed references.
    const std::uint64_t* fast_scalars = nullptr;
    jobject fast_refs[2] = {nullptr, nullptr};
    // Array entry: bulk scalar array plus reference array; either
    // may be null when the method has no parameters of that class.
    jlongArray scalar_array = nullptr;
    jobjectArray ref_array = nullptr;
    bool arrays = false;
};

Status execute_jni_entry(JNIEnv* env,
                         const container::VmpProgram& program,
                         std::uint32_t method_id,
                         jobject thiz,
                         const EntryArgs& args,
                         ExecuteResult& result,
                         std::size_t max_steps) noexcept {
    if (env == nullptr) {
        result.status = Status::kInvalidArgument;
        return result.status;
    }
    const container::MethodMeta* meta = program.methods.find_method(method_id);
    if (meta == nullptr || meta->registers_size > container::kMaxVmpRegisters ||
        meta->ins_size > meta->registers_size ||
        meta->param_kinds_rel_off + meta->param_count >
            program.methods.param_kinds.size()) {
        result.status = Status::kInvalidMethod;
        throw_runtime_exception(env, status_to_string(result.status));
        return result.status;
    }
    // Validate kinds and count the two slot streams before
    // touching the frame: parameter slots (this + params, wide =
    // 2) must fit the declared input area, and the register entry
    // only carries four scalar and two reference slots.
    std::size_t required = meta->is_static() ? 0 : 1;
    std::size_t scalar_count = 0;
    std::size_t ref_count = 0;
    for (std::uint8_t i = 0; i < meta->param_count; ++i) {
        const std::uint8_t kind =
            program.methods.param_kinds[meta->param_kinds_rel_off + i];
        if (kind > shld::value_kind::DOUBLE) {
            result.status = Status::kInvalidMethod;
            throw_runtime_exception(env, status_to_string(result.status));
            return result.status;
        }
        if (kind == shld::value_kind::OBJ) {
            ++ref_count;
            required += 1;
        } else {
            ++scalar_count;
            required += (kind == shld::value_kind::LONG ||
                         kind == shld::value_kind::DOUBLE)
                            ? 2
                            : 1;
        }
    }
    if (required > meta->ins_size) {
        result.status = Status::kInvalidMethod;
        throw_runtime_exception(env, status_to_string(result.status));
        return result.status;
    }
    if (!args.arrays && (scalar_count > 4 || ref_count > 2)) {
        result.status = Status::kInvalidArgument;
        throw_runtime_exception(env, "register entry slot overflow");
        return result.status;
    }
    if (!args.arrays && scalar_count > 0 && args.fast_scalars == nullptr) {
        result.status = Status::kInvalidArgument;
        throw_runtime_exception(env, "missing scalar slots");
        return result.status;
    }
    if (args.arrays && scalar_count > 0 && args.scalar_array == nullptr) {
        result.status = Status::kInvalidArgument;
        throw_runtime_exception(env, "missing scalar array");
        return result.status;
    }
    if (args.arrays && ref_count > 0 && args.ref_array == nullptr) {
        result.status = Status::kInvalidArgument;
        throw_runtime_exception(env, "missing reference array");
        return result.status;
    }

    // Bulk-copy the scalar stream in one JNI call. A short array
    // surfaces as a pending ArrayIndexOutOfBoundsException from
    // the region copy, which is checked before any slot is read.
    std::uint64_t stack_scalars[32];
    std::vector<std::uint64_t> heap_scalars;
    const std::uint64_t* scalars = args.fast_scalars;
    if (args.arrays && scalar_count > 0) {
        std::uint64_t* dst = stack_scalars;
        if (scalar_count > 32) {
            heap_scalars.resize(scalar_count);
            dst = heap_scalars.data();
        }
        env->GetLongArrayRegion(args.scalar_array, 0,
                                static_cast<jsize>(scalar_count),
                                reinterpret_cast<jlong*>(dst));
        if (env->ExceptionCheck() == JNI_TRUE) {
            result.status = Status::kJniException;
            return result.status;
        }
        scalars = dst;
    }

    Frame frame;
    frame.init(meta->registers_size);
    std::size_t reg_idx = meta->registers_size - meta->ins_size;
    auto fail = [&](Status status, const char* message) {
        result.status = status;
        throw_runtime_exception(env, message);
        Runner cleanup(program, *meta, frame, env, 0, result);
        return status;
    };
    if (!meta->is_static()) {
        if (reg_idx >= frame.reg_count) {
            result.fault_register = static_cast<std::int32_t>(reg_idx);
            result.fault_frame_size = frame.reg_count;
            return fail(Status::kRegisterOutOfBounds,
                        "receiver slot out of bounds");
        }
        // Borrowed: the caller's reference outlives the frame.
        frame.store_ref(env, static_cast<std::uint8_t>(reg_idx), thiz,
                        0, /*borrowed=*/true);
        ++reg_idx;
    }
    std::size_t scalar_idx = 0;
    std::size_t ref_idx = 0;
    for (std::uint8_t i = 0; i < meta->param_count; ++i) {
        const std::uint8_t kind =
            program.methods.param_kinds[meta->param_kinds_rel_off + i];
        const bool wide = kind == shld::value_kind::LONG ||
                          kind == shld::value_kind::DOUBLE;
        if (reg_idx + (wide ? 2 : 1) > frame.reg_count) {
            result.fault_register = static_cast<std::int32_t>(reg_idx);
            result.fault_frame_size = frame.reg_count;
            return fail(Status::kRegisterOutOfBounds,
                        "parameter slot out of bounds");
        }
        if (kind == shld::value_kind::OBJ) {
            if (args.arrays) {
                jobject ref = env->GetObjectArrayElement(
                    args.ref_array, static_cast<jsize>(ref_idx));
                if (env->ExceptionCheck() == JNI_TRUE) {
                    if (ref != nullptr) env->DeleteLocalRef(ref);
                    result.status = Status::kJniException;
                    Runner cleanup(program, *meta, frame, env, 0, result);
                    return result.status;
                }
                // The element fetch minted this local reference;
                // the frame slot owns it now.
                frame.store_ref(env, static_cast<std::uint8_t>(reg_idx), ref);
            } else {
                frame.store_ref(env, static_cast<std::uint8_t>(reg_idx),
                                args.fast_refs[ref_idx], 0,
                                /*borrowed=*/true);
            }
            ++ref_idx;
            ++reg_idx;
        } else {
            frame.regs[reg_idx].set_raw(
                normalize_scalar(scalars[scalar_idx], kind), kind);
            ++scalar_idx;
            reg_idx += wide ? 2 : 1;
        }
    }
    result.fault_method_id = method_id;
    Runner runner(program, *meta, frame, env, max_steps, result);
    const Status exec_status = runner.run();
    if (exec_status == Status::kOk &&
        meta->ret_kind != shld::value_kind::VOID &&
        meta->ret_kind != shld::value_kind::OBJ) {
        result.i64_value = normalize_scalar(result.i64_value, meta->ret_kind);
        result.i32_value = static_cast<std::int32_t>(
            static_cast<std::uint32_t>(result.i64_value & 0xffffffffull));
    }
    if (exec_status != Status::kOk && env->ExceptionCheck() != JNI_TRUE) {
        char message[224];
        if (result.fault_opcode >= 0) {
            std::snprintf(message, sizeof(message),
                          "%s (method=%u pc=%zu opcode=0x%02x reg=%d regs=%zu native=%s)",
                          status_to_string(exec_status), method_id,
                          result.fault_pc,
                          static_cast<unsigned>(result.fault_opcode),
                          result.fault_register, result.fault_frame_size,
                          kNativeAbiMarker);
        } else {
            std::snprintf(message, sizeof(message), "%s (method=%u native=%s)",
                          status_to_string(exec_status), method_id,
                          kNativeAbiMarker);
        }
        throw_runtime_exception(env, message);
    }
    return exec_status;
}

}  // namespace

Status VmpInterpreter::execute_jni_fast(JNIEnv* env,
                                        const container::VmpProgram& program,
                                        std::uint32_t method_id,
                                        jobject thiz,
                                        const std::uint64_t* scalars,
                                        jobject r0,
                                        jobject r1,
                                        ExecuteResult& result,
                                        std::size_t max_steps) const noexcept {
    EntryArgs args;
    args.fast_scalars = scalars;
    args.fast_refs[0] = r0;
    args.fast_refs[1] = r1;
    args.arrays = false;
    return execute_jni_entry(env, program, method_id, thiz, args, result,
                             max_steps);
}

Status VmpInterpreter::execute_jni_arrays(JNIEnv* env,
                                          const container::VmpProgram& program,
                                          std::uint32_t method_id,
                                          jobject thiz,
                                          jlongArray scalars,
                                          jobjectArray refs,
                                          ExecuteResult& result,
                                          std::size_t max_steps) const noexcept {
    EntryArgs args;
    args.scalar_array = scalars;
    args.ref_array = refs;
    args.arrays = true;
    return execute_jni_entry(env, program, method_id, thiz, args, result,
                             max_steps);
}

}  // namespace shield
