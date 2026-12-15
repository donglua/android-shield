#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include <jni.h>
#include <shield/vmp_interpreter.hpp>

namespace shield::runtime {

// One frame-owned reference slot. Registers share a slot through
// MOVE_OBJ by bumping pin_count instead of minting a new JNI
// local reference; the underlying local reference is deleted
// only when the last pin drops and the slot is not borrowed
// (borrowed slots wrap references owned by the caller or a
// parent frame and are never deleted here).
struct RefSlot {
    jobject local_ref = nullptr;
    std::uint16_t pin_count = 0;
    bool borrowed = false;
    // Cached array component kind (shld::value_kind), or 0xFF
    // when not probed yet. Lets AGET/APUT skip the repeated
    // IsInstanceOf("[F"/"[D") dispatch probe in hot loops.
    std::uint8_t array_elem_kind = 0xFFu;
    // Cached array length, or -1 when not probed yet. Java
    // array lengths are immutable, so the cache never stales.
    std::int32_t array_len = -1;
};

// Thread-local chunked arena for VMP stack frames. Chunks are
// append-only and never reallocated, so a parent frame's
// VReg*/RefSlot* stays valid across nested VMP execution.
// Allocation is a cursor bump inside the current chunk (a new
// chunk is linked only when the current one fills); frame exit
// restores the checkpoint cursor in O(1). Steady-state frame
// entry therefore performs no heap allocation, and the C++
// stack frame only carries the small control structure instead
// of a full register file.
class VmpFrameArena final {
public:
    static constexpr std::size_t kRegChunkCap = 4096;
    static constexpr std::size_t kRefChunkCap = 1024;
    // Chunks retained per thread after the outermost frame
    // exits. Deep recursion grows the arena to its high-water
    // mark; without a trim every thread that ever ran a deep
    // VMP stack would pin that memory for its whole lifetime.
    // Two chunks cover ordinary frame nesting without
    // reallocation churn.
    static constexpr std::size_t kRetainedRegChunks = 2;
    static constexpr std::size_t kRetainedRefChunks = 2;

    struct Checkpoint {
        std::size_t reg_chunk_idx = 0;
        std::size_t reg_used = 0;
        std::size_t ref_chunk_idx = 0;
        std::size_t ref_used = 0;
    };

    static VmpFrameArena& thread_local_instance() noexcept;

    Checkpoint checkpoint() const noexcept;
    void restore(const Checkpoint& cp) noexcept;

    // Zero-initialized slices of `count` slots, or nullptr when
    // count is zero. The returned pointer stays valid until the
    // matching restore() (and across any nested allocations).
    VReg* alloc_regs(std::size_t count) noexcept;
    RefSlot* alloc_refs(std::size_t count) noexcept;

    // Retained chunk counts, for tests and memory accounting.
    std::size_t retained_reg_chunks() const noexcept {
        return reg_chunks_.size();
    }
    std::size_t retained_ref_chunks() const noexcept {
        return ref_chunks_.size();
    }

private:
    struct RegChunk {
        std::unique_ptr<VReg[]> data;
        std::size_t capacity = 0;
        std::size_t used = 0;
    };
    struct RefChunk {
        std::unique_ptr<RefSlot[]> data;
        std::size_t capacity = 0;
        std::size_t used = 0;
    };

    std::vector<RegChunk> reg_chunks_;
    std::size_t cur_reg_chunk_ = 0;
    std::vector<RefChunk> ref_chunks_;
    std::size_t cur_ref_chunk_ = 0;
};

}  // namespace shield::runtime
