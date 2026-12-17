#pragma once

#include <cstddef>
#include <cstdint>

#include <jni.h>

namespace shield::runtime {

// Process-wide cache for JNI class/method/field resolution.
//
// Resolution results are keyed by name strings plus the
// application ClassLoader generation (see runtime_state.hpp):
// the same class name resolved under a different loader is a
// different class, so a loader change makes every prior entry
// unreachable and the stale entries are swept. Within one loader
// generation a name denotes one class for the life of the
// process on ART (application classes are not unloaded while the
// loader is reachable, and each cached entry holds a global
// reference that keeps its class -- and therefore its loader --
// alive), so cached jmethodID/jfieldID values stay valid.
//
// Entries are immutable once published. A lookup returns a
// handle that shares ownership of the entry: eviction or a cache
// clear only unlinks the entry, and the entry's global reference
// is retired for deletion once the last handle is released, so a
// caller can never observe a freed class or a stale ID. JNI
// resolution itself always runs outside the cache locks; only
// the map operations are locked, sharded by key hash.
//
// Failed resolutions are never cached: the pending JNI exception
// is the result, and a later attempt re-resolves (and rethrows)
// exactly as an uncached call would.
//
// The cache is a runtime-internal optimization: it changes no
// payload format, bridge signature, or opcode, so it does not
// require a native ABI marker bump.

enum class ResolutionKind : std::uint8_t {
    kClass,
    kMethodInstance,
    kMethodStatic,
    // invoke-super: resolution depends on the declaring class
    // (dispatch anchors at its superclass), not only the owner.
    kMethodSuper,
    kFieldInstance,
    kFieldStatic,
};

struct ResolutionEntry;

// Shared-ownership handle to one resolved class/member. `cls()`
// is the class to pass to the matching JNI call: the owner class
// for instance/static members, the dispatch class for
// invoke-super. The handle must outlive the JNI call that uses
// `cls()`/`mid()`/`fid()`.
class ResolutionHandle final {
public:
    ResolutionHandle() noexcept = default;
    ~ResolutionHandle();
    ResolutionHandle(const ResolutionHandle&) noexcept;
    ResolutionHandle(ResolutionHandle&& other) noexcept
        : entry_(other.entry_), cls_(other.cls_), mid_(other.mid_),
          fid_(other.fid_) {
        other.entry_ = nullptr;
    }
    ResolutionHandle& operator=(const ResolutionHandle&) noexcept;
    ResolutionHandle& operator=(ResolutionHandle&& other) noexcept {
        if (this != &other) {
            reset();
            entry_ = other.entry_;
            cls_ = other.cls_;
            mid_ = other.mid_;
            fid_ = other.fid_;
            other.entry_ = nullptr;
        }
        return *this;
    }

    explicit operator bool() const noexcept { return entry_ != nullptr; }
    // Inline field reads: the handle snapshots the entry's
    // immutable resolution result at lookup time.
    jclass cls() const noexcept { return cls_; }
    jmethodID mid() const noexcept { return mid_; }
    jfieldID fid() const noexcept { return fid_; }
    void reset() noexcept;

    // Internal: wraps an entry whose reference count the caller
    // has already incremented for this handle.
    ResolutionHandle(ResolutionEntry* entry, jclass cls, jmethodID mid,
                     jfieldID fid) noexcept
        : entry_(entry), cls_(cls), mid_(mid), fid_(fid) {}

private:

    // Intrusively reference-counted; see resolution_cache.cpp.
    ResolutionEntry* entry_ = nullptr;
    jclass cls_ = nullptr;
    jmethodID mid_ = nullptr;
    jfieldID fid_ = nullptr;
};

// Resolve a class by FindClass name (e.g. "java/lang/String",
// "[I"), falling back to the cached application ClassLoader via
// Class.forName when FindClass cannot see it. On failure returns
// an empty handle with the JNI exception left pending, matching
// the uncached FindClass contract.
ResolutionHandle resolve_class_cached(JNIEnv* env, const char* name) noexcept;

// Resolve an instance/static method or field on the named owner
// class. On failure returns an empty handle with the JNI
// exception left pending.
ResolutionHandle resolve_method_cached(JNIEnv* env, bool is_static,
                                       const char* owner_name,
                                       const char* name,
                                       const char* desc) noexcept;
ResolutionHandle resolve_field_cached(JNIEnv* env, bool is_static,
                                      const char* owner_name,
                                      const char* name,
                                      const char* desc) noexcept;

// Resolve an invoke-super target: interface owners dispatch on
// the owner itself; class owners anchor at the superclass of
// `declaring_name`. Fallback outcomes that could change if a
// class later becomes loadable are returned uncached.
ResolutionHandle resolve_super_method_cached(JNIEnv* env,
                                             const char* declaring_name,
                                             const char* owner_name,
                                             const char* name,
                                             const char* desc) noexcept;

// Drop every entry. Outstanding handles stay valid; their global
// references are deleted once released and a later cache call
// drains the retire queue with a live JNIEnv. Intended for
// loader teardown and tests.
void clear_resolution_cache(JNIEnv* env) noexcept;

// Monotonic counter bumped on every clear_resolution_cache() call so
// thread-local L1 caches invalidate without locking.
std::uint64_t resolution_cache_epoch() noexcept;

// Register a single optional callback invoked on the calling thread
// during clear_resolution_cache() to release thread-local L1 handles
// before retiring global references.
void register_thread_local_flush_hook(void (*hook)() noexcept) noexcept;

// Defer deletion of a JNI global reference until a thread with a
// live JNIEnv drains the process-wide retire queue (used when
// thread-local caches tear down without a JNIEnv).
void retire_global_ref(jobject ref) noexcept;
void drain_retired_global_refs(JNIEnv* env) noexcept;

struct ResolutionCacheStats {
    std::size_t entries = 0;
    std::size_t hits = 0;
    std::size_t misses = 0;
    std::size_t evictions = 0;
};
ResolutionCacheStats resolution_cache_stats() noexcept;

// Total entry capacity across all shards (LRU eviction per
// shard). Each entry holds at most one global reference, so this
// also bounds the global references the cache pins. Exposed for
// tests and tuning; the default is sized for application-scale
// member counts.
void set_resolution_cache_capacity(std::size_t total_entries) noexcept;

}  // namespace shield::runtime
