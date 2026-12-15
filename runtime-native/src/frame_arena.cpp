#include <shield/frame_arena.hpp>

#include <algorithm>

namespace shield::runtime {
namespace {

// Shared cursor-bump allocation over append-only chunks. A
// request larger than the standard chunk gets a dedicated chunk
// sized to the request. Existing chunks past the cursor (left
// over from a deeper frame that already restored) are reused
// when they fit; their previous contents are dead by the
// stack discipline of checkpoint/restore.
template <typename Chunk, typename Slot>
Slot* alloc_slice(std::vector<Chunk>& chunks, std::size_t& cur,
                  std::size_t standard_cap, std::size_t count) noexcept {
    if (count == 0) {
        return nullptr;
    }
    if (chunks.empty()) {
        Chunk chunk;
        chunk.capacity = std::max(standard_cap, count);
        chunk.data.reset(new Slot[chunk.capacity]);
        chunks.push_back(std::move(chunk));
        cur = 0;
    }
    if (chunks[cur].capacity - chunks[cur].used < count) {
        const std::size_t next = cur + 1;
        if (next < chunks.size() && chunks[next].capacity >= count) {
            cur = next;
            chunks[cur].used = 0;
        } else {
            Chunk chunk;
            chunk.capacity = std::max(standard_cap, count);
            chunk.data.reset(new Slot[chunk.capacity]);
            // Inserting moves Chunk structs (unique_ptr handles),
            // never the slot storage, so live parent-frame
            // pointers stay valid.
            chunks.insert(chunks.begin() + static_cast<std::ptrdiff_t>(next),
                          std::move(chunk));
            cur = next;
        }
    }
    Chunk& chunk = chunks[cur];
    Slot* slice = chunk.data.get() + chunk.used;
    chunk.used += count;
    for (std::size_t i = 0; i < count; ++i) {
        slice[i] = Slot{};
    }
    return slice;
}

}  // namespace

VmpFrameArena& VmpFrameArena::thread_local_instance() noexcept {
    static thread_local VmpFrameArena arena;
    return arena;
}

VmpFrameArena::Checkpoint VmpFrameArena::checkpoint() const noexcept {
    Checkpoint cp;
    cp.reg_chunk_idx = cur_reg_chunk_;
    cp.reg_used = reg_chunks_.empty() ? 0 : reg_chunks_[cur_reg_chunk_].used;
    cp.ref_chunk_idx = cur_ref_chunk_;
    cp.ref_used = ref_chunks_.empty() ? 0 : ref_chunks_[cur_ref_chunk_].used;
    return cp;
}

void VmpFrameArena::restore(const Checkpoint& cp) noexcept {
    cur_reg_chunk_ = cp.reg_chunk_idx;
    if (cur_reg_chunk_ < reg_chunks_.size()) {
        reg_chunks_[cur_reg_chunk_].used = cp.reg_used;
    }
    cur_ref_chunk_ = cp.ref_chunk_idx;
    if (cur_ref_chunk_ < ref_chunks_.size()) {
        ref_chunks_[cur_ref_chunk_].used = cp.ref_used;
    }
    // Outermost frame exit: no live slice can reference the
    // chunks past the retained prefix (an outer frame would
    // hold ref slots, so its checkpoint could not be all-zero),
    // so return the high-water excess to the allocator instead
    // of pinning it for the thread's lifetime.
    if (cp.reg_chunk_idx == 0 && cp.reg_used == 0 &&
        cp.ref_chunk_idx == 0 && cp.ref_used == 0) {
        if (reg_chunks_.size() > kRetainedRegChunks) {
            reg_chunks_.resize(kRetainedRegChunks);
            reg_chunks_.shrink_to_fit();
        }
        if (ref_chunks_.size() > kRetainedRefChunks) {
            ref_chunks_.resize(kRetainedRefChunks);
            ref_chunks_.shrink_to_fit();
        }
    }
}

VReg* VmpFrameArena::alloc_regs(std::size_t count) noexcept {
    return alloc_slice<RegChunk, VReg>(reg_chunks_, cur_reg_chunk_,
                                       kRegChunkCap, count);
}

RefSlot* VmpFrameArena::alloc_refs(std::size_t count) noexcept {
    return alloc_slice<RefChunk, RefSlot>(ref_chunks_, cur_ref_chunk_,
                                          kRefChunkCap, count);
}

}  // namespace shield::runtime
