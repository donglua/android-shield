#include <shield/resolution_cache.hpp>
#include <shield/runtime_state.hpp>

#include <atomic>
#include <cstring>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace shield::runtime {

struct ResolutionEntry {
    ResolutionKind kind = ResolutionKind::kClass;
    std::uint64_t loader_gen = 0;
    // Key parts; meaning per kind is documented at the resolve
    // entry points.
    std::string a;
    std::string b;
    std::string c;
    std::string d;
    jclass cls = nullptr;
    jmethodID mid = nullptr;
    jfieldID fid = nullptr;
    // When set, `cls` is borrowed from this entry (the owner
    // class entry) and kept alive through it; otherwise the
    // entry owns `cls` as a global reference.
    ResolutionHandle keep_alive;
    bool own_class_ref = false;
    // Intrusive reference count: one reference for the cache
    // slot while linked, one per outstanding handle. Eviction
    // only unlinks; the entry (and its global reference) lives
    // until the last handle is released, so a caller can never
    // observe a freed class or a stale ID.
    std::atomic<std::uint32_t> refs{1};
    // Valid only while the entry is linked in a shard; guarded
    // by that shard's mutex.
    std::list<ResolutionEntry*>::iterator lru_it;

    ResolutionEntry() = default;
    ResolutionEntry(const ResolutionEntry&) = delete;
    ResolutionEntry& operator=(const ResolutionEntry&) = delete;
    ~ResolutionEntry();

    void add_ref() noexcept {
        refs.fetch_add(1, std::memory_order_relaxed);
    }
    // Returns true when this call destroyed the entry.
    bool release() noexcept {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            delete this;
            return true;
        }
        return false;
    }
};

ResolutionHandle::~ResolutionHandle() { reset(); }

ResolutionHandle::ResolutionHandle(const ResolutionHandle& other) noexcept
    : entry_(other.entry_), cls_(other.cls_), mid_(other.mid_),
      fid_(other.fid_) {
    if (entry_ != nullptr) {
        entry_->add_ref();
    }
}

ResolutionHandle& ResolutionHandle::operator=(
    const ResolutionHandle& other) noexcept {
    if (this != &other) {
        if (other.entry_ != nullptr) {
            other.entry_->add_ref();
        }
        reset();
        entry_ = other.entry_;
        cls_ = other.cls_;
        mid_ = other.mid_;
        fid_ = other.fid_;
    }
    return *this;
}

void ResolutionHandle::reset() noexcept {
    if (entry_ != nullptr) {
        ResolutionEntry* entry = entry_;
        entry_ = nullptr;
        cls_ = nullptr;
        mid_ = nullptr;
        fid_ = nullptr;
        entry->release();
    }
}

namespace {

// ---- retire queue -------------------------------------------------
// Global references whose owning entry has been destroyed. The
// destroying thread may have no JNIEnv (a handle released on a
// detached thread), so deletion is deferred to the next cache
// call, which always runs with a live env. The queue object is
// intentionally leaked: entries can outlive static destruction
// order at process exit, and a leaked empty queue is harmless.
struct RetireQueue {
    std::mutex mutex;
    std::vector<jobject> refs;
};

// Namespace-scope so the hot path can test it with a plain load.
std::atomic<bool> retire_pending{false};

RetireQueue& retire_queue() noexcept {
    static RetireQueue* queue = new RetireQueue();
    return *queue;
}
}  // namespace

void retire_global_ref(jobject ref) noexcept {
    if (ref == nullptr) {
        return;
    }
    RetireQueue& queue = retire_queue();
    {
        std::lock_guard<std::mutex> lock(queue.mutex);
        queue.refs.push_back(ref);
    }
    retire_pending.store(true, std::memory_order_release);
}

void drain_retired_global_refs(JNIEnv* env) noexcept {
    if (env == nullptr ||
        !retire_pending.load(std::memory_order_acquire)) {
        return;
    }
    RetireQueue& queue = retire_queue();
    while (retire_pending.exchange(false, std::memory_order_acq_rel)) {
        std::vector<jobject> refs;
        {
            std::lock_guard<std::mutex> lock(queue.mutex);
            refs.swap(queue.refs);
        }
        // DeleteGlobalRef is permitted with a pending exception.
        for (jobject ref : refs) {
            env->DeleteGlobalRef(ref);
        }
    }
}

namespace {

void drain_retired(JNIEnv* env) noexcept {
    drain_retired_global_refs(env);
}

}  // namespace

ResolutionEntry::~ResolutionEntry() {
    if (own_class_ref) {
        retire_global_ref(cls);
    }
}

namespace {

// ---- sharded store ------------------------------------------------
// Open-addressing hash table per shard (linear probing): the
// hit path is one array probe plus the key comparison, with no
// node allocation or pointer chase. LRU order is tracked in a
// side list for eviction.

struct KeyView {
    ResolutionKind kind;
    std::uint64_t loader_gen;
    std::string_view a;
    std::string_view b;
    std::string_view c;
    std::string_view d;
};

std::uint64_t load_u32(const char* data) noexcept {
    std::uint32_t value = 0;
    std::memcpy(&value, data, 4);
    return value;
}
std::uint64_t load_u64(const char* data) noexcept {
    std::uint64_t value = 0;
    std::memcpy(&value, data, 8);
    return value;
}

// Sampled hash: kind, loader generation, and for each part its
// length plus head/tail words. Full string equality is always
// checked on a hash match, so sampling only needs good
// distribution, not completeness; class/member names differ in
// their head or tail in practice. Accumulation is rotate/xor
// with a single avalanche at the end, keeping the dependency
// chain short on the hit path.
std::size_t hash_key(const KeyView& key) noexcept {
    std::uint64_t hash = key.loader_gen ^
                         (static_cast<std::uint64_t>(key.kind) *
                          0x9e3779b97f4a7c15ull);
    const std::string_view parts[4] = {key.a, key.b, key.c, key.d};
    for (const std::string_view part : parts) {
        const char* data = part.data();
        const std::size_t size = part.size();
        std::uint64_t sample = size * 0x9e3779b97f4a7c15ull;
        if (size >= 8) {
            sample ^= load_u64(data);
            sample ^= load_u64(data + size - 8) * 0xbf58476d1ce4e5b9ull;
            if (size > 16) {
                sample ^= load_u64(data + size / 2 - 4) *
                          0x94d049bb133111ebull;
            }
        } else if (size >= 4) {
            sample ^= load_u32(data) |
                      (load_u32(data + size - 4) << 32);
        } else {
            for (std::size_t i = 0; i < size; ++i) {
                sample ^= static_cast<std::uint64_t>(
                              static_cast<std::uint8_t>(data[i]))
                          << (8 * i);
            }
        }
        hash = ((hash << 23) | (hash >> 41)) ^ sample;
    }
    // splitmix64 avalanche.
    hash ^= hash >> 30;
    hash *= 0xbf58476d1ce4e5b9ull;
    hash ^= hash >> 27;
    hash *= 0x94d049bb133111ebull;
    hash ^= hash >> 31;
    return static_cast<std::size_t>(hash);
}

bool part_equals(const std::string& lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    const char* a = lhs.data();
    const char* b = rhs.data();
    for (std::size_t i = 0; i < rhs.size(); ++i) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

bool key_matches(const ResolutionEntry& entry, const KeyView& key) noexcept {
    return entry.kind == key.kind && entry.loader_gen == key.loader_gen &&
           part_equals(entry.a, key.a) && part_equals(entry.b, key.b) &&
           part_equals(entry.c, key.c) && part_equals(entry.d, key.d);
}

std::string_view view_of(const char* text) noexcept {
    return text != nullptr ? std::string_view(text) : std::string_view();
}

constexpr std::size_t kShardCount = 16;

struct Shard {
    struct Slot {
        std::size_t hash = 0;
        ResolutionEntry* entry = nullptr;
    };
    std::mutex mutex;
    std::vector<Slot> slots;
    std::size_t used = 0;
    std::list<ResolutionEntry*> lru;  // front = most recent
    // Guarded by `mutex`; shard-local so the hit path needs no
    // atomic read-modify-write for statistics.
    std::size_t hits = 0;
    std::size_t misses = 0;
    std::size_t evictions = 0;
};

struct Store {
    Shard shards[kShardCount];
    std::atomic<std::size_t> capacity{8192};
    std::atomic<std::uint64_t> seen_loader_gen{0};
};

// Leaked for the same reason as the retire queue. Published
// through an atomic pointer so the hot path is a single load
// rather than a function-local-static guard check.
std::atomic<Store*> store_ptr{nullptr};

Store& store() noexcept {
    Store* instance = store_ptr.load(std::memory_order_acquire);
    if (instance == nullptr) {
        Store* fresh = new Store();
        if (store_ptr.compare_exchange_strong(instance, fresh,
                                              std::memory_order_acq_rel)) {
            instance = fresh;
        } else {
            delete fresh;
        }
    }
    return *instance;
}

// Probe for `key`; returns the slot index of the matching entry
// or of the first empty slot. Caller holds the shard mutex and
// the table is non-empty with at least one empty slot.
std::size_t probe(const Shard& shard, const KeyView& key,
                  std::size_t hash) noexcept {
    const std::size_t mask = shard.slots.size() - 1;
    std::size_t idx = hash & mask;
    while (true) {
        const Shard::Slot& slot = shard.slots[idx];
        if (slot.entry == nullptr ||
            (slot.hash == hash && key_matches(*slot.entry, key))) {
            return idx;
        }
        idx = (idx + 1) & mask;
    }
}

void rehash(Shard& shard, std::size_t new_size) {
    std::vector<Shard::Slot> fresh(new_size);
    const std::size_t mask = new_size - 1;
    for (const Shard::Slot& slot : shard.slots) {
        if (slot.entry == nullptr) {
            continue;
        }
        std::size_t idx = slot.hash & mask;
        while (fresh[idx].entry != nullptr) {
            idx = (idx + 1) & mask;
        }
        fresh[idx] = slot;
    }
    shard.slots.swap(fresh);
}

// Backward-shift deletion for linear probing (Knuth 6.4R):
// entries after the erased slot that probed past it are shifted
// back so probe chains stay intact without tombstones.
void erase_slot(Shard& shard, std::size_t idx) noexcept {
    const std::size_t mask = shard.slots.size() - 1;
    std::size_t hole = idx;
    std::size_t scan = idx;
    while (true) {
        shard.slots[hole].entry = nullptr;
        std::size_t home = 0;
        do {
            scan = (scan + 1) & mask;
            if (shard.slots[scan].entry == nullptr) {
                --shard.used;
                return;
            }
            home = shard.slots[scan].hash & mask;
            // The scanned entry may move into the hole unless
            // its home lies in the cyclic interval (hole, scan].
        } while (hole < scan ? (hole < home && home <= scan)
                             : (hole < home || home <= scan));
        shard.slots[hole] = shard.slots[scan];
        hole = scan;
    }
}

// Unlink the given entry from its shard. Caller holds the mutex.
void unlink_entry(Shard& shard, ResolutionEntry* entry) noexcept {
    const KeyView key{entry->kind, entry->loader_gen, entry->a, entry->b,
                      entry->c, entry->d};
    const std::size_t idx = probe(shard, key, hash_key(key));
    if (shard.slots[idx].entry == entry) {
        erase_slot(shard, idx);
    }
    shard.lru.erase(entry->lru_it);
}

// A loader change makes all prior entries unreachable by key;
// sweep them so the old loader's classes are not pinned until
// LRU eviction happens to reach them.
void sweep_stale_generations(JNIEnv* env, std::uint64_t gen) noexcept {
    Store& s = store();
    if (s.seen_loader_gen.load(std::memory_order_acquire) == gen) {
        return;
    }
    if (s.seen_loader_gen.exchange(gen, std::memory_order_acq_rel) == gen) {
        return;
    }
    std::vector<ResolutionEntry*> victims;
    for (Shard& shard : s.shards) {
        std::vector<ResolutionEntry*> shard_victims;
        {
            std::lock_guard<std::mutex> lock(shard.mutex);
            for (const Shard::Slot& slot : shard.slots) {
                if (slot.entry != nullptr &&
                    slot.entry->loader_gen != gen) {
                    shard_victims.push_back(slot.entry);
                }
            }
            for (ResolutionEntry* victim : shard_victims) {
                unlink_entry(shard, victim);
            }
        }
        victims.insert(victims.end(), shard_victims.begin(),
                       shard_victims.end());
    }
    for (ResolutionEntry* victim : victims) {
        victim->release();  // destroy outside shard locks
    }
    drain_retired(env);
}

ResolutionHandle cache_lookup(JNIEnv* env, ResolutionKind kind,
                              const char* a, const char* b, const char* c,
                              const char* d) noexcept {
    drain_retired(env);
    const std::uint64_t gen = app_class_loader_generation();
    sweep_stale_generations(env, gen);
    const KeyView key{kind, gen, view_of(a), view_of(b), view_of(c),
                      view_of(d)};
    const std::size_t hash = hash_key(key);
    Shard& shard = store().shards[hash & (kShardCount - 1)];
    std::lock_guard<std::mutex> lock(shard.mutex);
    if (!shard.slots.empty()) {
        const std::size_t idx = probe(shard, key, hash);
        ResolutionEntry* entry = shard.slots[idx].entry;
        if (entry != nullptr) {
            ++shard.hits;
            if (shard.lru.front() != entry) {
                shard.lru.splice(shard.lru.begin(), shard.lru,
                                 entry->lru_it);
            }
            entry->add_ref();
            return ResolutionHandle(entry, entry->cls, entry->mid,
                                    entry->fid);
        }
    }
    ++shard.misses;
    return ResolutionHandle();
}

// Create an entry with one reference owned by the caller.
ResolutionEntry* make_entry(ResolutionKind kind, const char* a,
                            const char* b, const char* c, const char* d,
                            jclass cls, jmethodID mid, jfieldID fid,
                            const ResolutionHandle& keep_alive,
                            bool own_class_ref) noexcept {
    ResolutionEntry* entry = new ResolutionEntry();
    entry->kind = kind;
    entry->loader_gen = app_class_loader_generation();
    entry->a = view_of(a);
    entry->b = view_of(b);
    entry->c = view_of(c);
    entry->d = view_of(d);
    entry->cls = cls;
    entry->mid = mid;
    entry->fid = fid;
    entry->keep_alive = keep_alive;
    entry->own_class_ref = own_class_ref;
    return entry;
}

// Insert a freshly resolved entry, adopting the caller's
// reference on success. On a lost race the entry is destroyed
// (retiring its global reference, drained before return) and
// the winning handle is returned. Evicted entries are released
// outside the shard lock.
ResolutionHandle publish(JNIEnv* env, ResolutionEntry* entry) noexcept {
    const KeyView key{entry->kind, entry->loader_gen, entry->a, entry->b,
                      entry->c, entry->d};
    const std::size_t hash = hash_key(key);
    Shard& shard = store().shards[hash & (kShardCount - 1)];
    std::vector<ResolutionEntry*> victims;
    ResolutionHandle winner;
    bool adopted = false;
    {
        std::lock_guard<std::mutex> lock(shard.mutex);
        if (shard.slots.empty()) {
            rehash(shard, 64);
        }
        std::size_t idx = probe(shard, key, hash);
        ResolutionEntry* existing = shard.slots[idx].entry;
        if (existing != nullptr) {
            if (shard.lru.front() != existing) {
                shard.lru.splice(shard.lru.begin(), shard.lru,
                                 existing->lru_it);
            }
            existing->add_ref();
            winner = ResolutionHandle(existing, existing->cls, existing->mid,
                                      existing->fid);
        } else {
            if ((shard.used + 1) * 10 > shard.slots.size() * 7) {
                rehash(shard, shard.slots.size() * 2);
                idx = probe(shard, key, hash);
            }
            shard.slots[idx] = Shard::Slot{hash, entry};
            ++shard.used;
            shard.lru.push_front(entry);
            entry->lru_it = shard.lru.begin();
            entry->add_ref();  // winner handle; slot holds the other
            winner = ResolutionHandle(entry, entry->cls, entry->mid,
                                      entry->fid);
            adopted = true;
            std::size_t per_shard =
                store().capacity.load(std::memory_order_relaxed) /
                kShardCount;
            if (per_shard == 0) {
                per_shard = 1;
            }
            while (shard.used > per_shard) {
                ResolutionEntry* victim = shard.lru.back();
                unlink_entry(shard, victim);
                victims.push_back(victim);
                ++shard.evictions;
            }
        }
    }
    for (ResolutionEntry* victim : victims) {
        victim->release();
    }
    if (!adopted) {
        entry->release();  // destroys; retires its global reference
    }
    drain_retired(env);
    return winner;
}

// Wrap a transient (uncached) entry; adopts the caller's
// reference.
ResolutionHandle transient_handle(ResolutionEntry* entry) noexcept {
    return ResolutionHandle(entry, entry->cls, entry->mid, entry->fid);
}

// ---- JNI resolution (always outside cache locks) ------------------

thread_local bool in_loader_fallback = false;

struct FallbackGuard {
    bool previous;
    FallbackGuard() noexcept : previous(in_loader_fallback) {
        in_loader_fallback = true;
    }
    ~FallbackGuard() { in_loader_fallback = previous; }
};

ResolutionHandle resolve_class_no_fallback(JNIEnv* env,
                                           const char* name) noexcept {
    FallbackGuard guard;
    ResolutionHandle cls = resolve_class_cached(env, name);
    if (!cls && env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
    }
    return cls;
}

bool throwable_is_a(JNIEnv* env, jthrowable exc,
                    const char* class_name) noexcept {
    if (exc == nullptr) {
        return false;
    }
    const ResolutionHandle cls = resolve_class_no_fallback(env, class_name);
    if (!cls) {
        return false;
    }
    const bool match = env->IsInstanceOf(exc, cls.cls()) == JNI_TRUE;
    if (env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
    }
    return match;
}

jclass load_via_app_loader(JNIEnv* env, const char* findclass_name,
                           jobject loader) noexcept {
    // Class.forName resolution itself must not re-enter the
    // loader fallback.
    FallbackGuard guard;

    const ResolutionHandle class_cls =
        resolve_class_cached(env, "java/lang/Class");
    if (!class_cls) {
        return nullptr;
    }
    const ResolutionHandle for_name = resolve_method_cached(
        env, true, "java/lang/Class", "forName",
        "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;");
    if (!for_name) {
        return nullptr;
    }
    const std::size_t name_len =
        findclass_name != nullptr ? std::strlen(findclass_name) : 0;
    char dotted_stack[256];
    std::string dotted_heap;
    const char* dotted_cstr = nullptr;
    if (name_len < sizeof(dotted_stack)) {
        for (std::size_t i = 0; i < name_len; ++i) {
            const char ch = findclass_name[i];
            dotted_stack[i] = (ch == '/') ? '.' : ch;
        }
        dotted_stack[name_len] = '\0';
        dotted_cstr = dotted_stack;
    } else {
        dotted_heap.assign(findclass_name, name_len);
        for (char& ch : dotted_heap) {
            if (ch == '/') ch = '.';
        }
        dotted_cstr = dotted_heap.c_str();
    }
    jstring name_str = env->NewStringUTF(dotted_cstr);
    if (name_str == nullptr) {
        return nullptr;
    }
    jvalue args[3]{};
    args[0].l = name_str;
    args[1].z = JNI_FALSE;
    args[2].l = loader;
    jobject cls =
        env->CallStaticObjectMethodA(for_name.cls(), for_name.mid(), args);
    env->DeleteLocalRef(name_str);
    return static_cast<jclass>(cls);
}

void throw_ncdfe_for_cnf(JNIEnv* env, const char* name,
                         jthrowable cnf) noexcept {
    FallbackGuard guard;
    const ResolutionHandle ncdfe_cls =
        resolve_class_no_fallback(env, "java/lang/NoClassDefFoundError");
    if (!ncdfe_cls) {
        if (cnf != nullptr) {
            env->Throw(cnf);
            env->DeleteLocalRef(cnf);
        }
        return;
    }
    std::string message = "Failed resolution of: ";
    if (name != nullptr && name[0] == '[') {
        message += name;
    } else {
        message += 'L';
        message += (name != nullptr ? name : "");
        message += ';';
    }
    if (cnf != nullptr) {
        const ResolutionHandle ctor = resolve_method_cached(
            env, false, "java/lang/NoClassDefFoundError", "<init>",
            "(Ljava/lang/String;)V");
        const ResolutionHandle init_cause = resolve_method_cached(
            env, false, "java/lang/Throwable", "initCause",
            "(Ljava/lang/Throwable;)Ljava/lang/Throwable;");
        if (ctor && init_cause) {
            jstring msg_str = env->NewStringUTF(message.c_str());
            if (msg_str != nullptr) {
                jvalue ctor_arg{};
                ctor_arg.l = msg_str;
                jobject err =
                    env->NewObjectA(ncdfe_cls.cls(), ctor.mid(), &ctor_arg);
                env->DeleteLocalRef(msg_str);
                if (err != nullptr && env->ExceptionCheck() != JNI_TRUE) {
                    jvalue cause_arg{};
                    cause_arg.l = cnf;
                    jobject chained = env->CallObjectMethodA(
                        err, init_cause.mid(), &cause_arg);
                    if (chained != nullptr) {
                        env->DeleteLocalRef(chained);
                    }
                    if (env->ExceptionCheck() == JNI_TRUE) {
                        env->ExceptionClear();
                    }
                    env->Throw(static_cast<jthrowable>(err));
                    env->DeleteLocalRef(err);
                    env->DeleteLocalRef(cnf);
                    return;
                }
                if (err != nullptr) {
                    env->DeleteLocalRef(err);
                }
            }
        }
        if (env->ExceptionCheck() == JNI_TRUE) {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(cnf);
    }
    env->ThrowNew(ncdfe_cls.cls(), message.c_str());
}

// FindClass with application-loader fallback. Returns a local
// reference, or nullptr with the exception left pending.
jclass find_class_local(JNIEnv* env, const char* name) noexcept {
    jclass cls = env->FindClass(name);
    if (cls != nullptr) {
        return cls;
    }
    jobject loader = app_class_loader();
    if (loader == nullptr || in_loader_fallback) {
        return nullptr;  // keep FindClass exception pending
    }
    // On ART, JNI FindClass delegates to the loader and may throw
    // ClassNotFoundException directly rather than NoClassDefFoundError.
    // Fall back to the cached application loader for either missing-class
    // exception, while preserving linkage/init errors (e.g.
    // ExceptionInInitializerError) untouched.
    jthrowable find_exc = env->ExceptionOccurred();
    env->ExceptionClear();
    const bool find_is_ncdfe =
        throwable_is_a(env, find_exc, "java/lang/NoClassDefFoundError");
    const bool find_is_cnf =
        !find_is_ncdfe &&
        throwable_is_a(env, find_exc, "java/lang/ClassNotFoundException");
    if (find_exc != nullptr && !find_is_ncdfe && !find_is_cnf) {
        env->Throw(find_exc);
        env->DeleteLocalRef(find_exc);
        return nullptr;
    }

    cls = load_via_app_loader(env, name, loader);
    if (cls != nullptr) {
        if (find_exc != nullptr) {
            env->DeleteLocalRef(find_exc);
        }
        return cls;
    }

    // Both FindClass and Class.forName(name, false, loader) throw
    // ClassNotFoundException when the class is absent. Restore
    // NoClassDefFoundError so Dalvik bytecode (and catch handlers) see
    // the linkage error that bytecode class resolution produces.
    jthrowable fallback_exc = env->ExceptionOccurred();
    env->ExceptionClear();
    const bool fallback_is_cnf =
        throwable_is_a(env, fallback_exc, "java/lang/ClassNotFoundException");
    if (fallback_exc != nullptr && !fallback_is_cnf) {
        env->Throw(fallback_exc);
        env->DeleteLocalRef(fallback_exc);
        if (find_exc != nullptr) {
            env->DeleteLocalRef(find_exc);
        }
        return nullptr;
    }
    if (find_exc != nullptr && find_is_ncdfe) {
        if (fallback_exc != nullptr) {
            env->DeleteLocalRef(fallback_exc);
        }
        env->Throw(find_exc);
        env->DeleteLocalRef(find_exc);
        return nullptr;
    }
    jthrowable cnf_cause = fallback_exc != nullptr ? fallback_exc : find_exc;
    if (fallback_exc != nullptr && find_exc != nullptr) {
        env->DeleteLocalRef(find_exc);
    }
    throw_ncdfe_for_cnf(env, name, cnf_cause);
    return nullptr;
}

bool class_is_interface(JNIEnv* env, jclass cls) noexcept {
    const ResolutionHandle is_interface = resolve_method_cached(
        env, false, "java/lang/Class", "isInterface", "()Z");
    if (!is_interface) {
        env->ExceptionClear();  // degrade to the superclass path
        return false;
    }
    const jboolean value =
        env->CallBooleanMethodA(cls, is_interface.mid(), nullptr);
    if (env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
        return false;
    }
    return value == JNI_TRUE;
}

}  // namespace

ResolutionHandle resolve_class_cached(JNIEnv* env, const char* name) noexcept {
    if (env == nullptr || name == nullptr) {
        return ResolutionHandle();
    }
    if (ResolutionHandle hit =
            cache_lookup(env, ResolutionKind::kClass, name, nullptr, nullptr,
                         nullptr)) {
        return hit;
    }
    jclass local = find_class_local(env, name);
    if (local == nullptr) {
        return ResolutionHandle();  // exception pending, not cached
    }
    jclass global = static_cast<jclass>(env->NewGlobalRef(local));
    env->DeleteLocalRef(local);
    if (global == nullptr) {
        return ResolutionHandle();
    }
    return publish(env, make_entry(ResolutionKind::kClass, name, nullptr,
                                   nullptr, nullptr, global, nullptr,
                                   nullptr, ResolutionHandle(), true));
}

ResolutionHandle resolve_method_cached(JNIEnv* env, bool is_static,
                                       const char* owner_name,
                                       const char* name,
                                       const char* desc) noexcept {
    if (env == nullptr || owner_name == nullptr || name == nullptr ||
        desc == nullptr) {
        return ResolutionHandle();
    }
    const ResolutionKind kind = is_static ? ResolutionKind::kMethodStatic
                                          : ResolutionKind::kMethodInstance;
    if (ResolutionHandle hit =
            cache_lookup(env, kind, owner_name, name, desc, nullptr)) {
        return hit;
    }
    const ResolutionHandle owner = resolve_class_cached(env, owner_name);
    if (!owner) {
        return ResolutionHandle();
    }
    jmethodID mid = is_static
                        ? env->GetStaticMethodID(owner.cls(), name, desc)
                        : env->GetMethodID(owner.cls(), name, desc);
    if (mid == nullptr) {
        return ResolutionHandle();  // exception pending, not cached
    }
    return publish(env, make_entry(kind, owner_name, name, desc, nullptr,
                                   owner.cls(), mid, nullptr, owner, false));
}

ResolutionHandle resolve_field_cached(JNIEnv* env, bool is_static,
                                      const char* owner_name,
                                      const char* name,
                                      const char* desc) noexcept {
    if (env == nullptr || owner_name == nullptr || name == nullptr ||
        desc == nullptr) {
        return ResolutionHandle();
    }
    const ResolutionKind kind = is_static ? ResolutionKind::kFieldStatic
                                          : ResolutionKind::kFieldInstance;
    if (ResolutionHandle hit =
            cache_lookup(env, kind, owner_name, name, desc, nullptr)) {
        return hit;
    }
    const ResolutionHandle owner = resolve_class_cached(env, owner_name);
    if (!owner) {
        return ResolutionHandle();
    }
    jfieldID fid = is_static
                       ? env->GetStaticFieldID(owner.cls(), name, desc)
                       : env->GetFieldID(owner.cls(), name, desc);
    if (fid == nullptr) {
        return ResolutionHandle();  // exception pending, not cached
    }
    return publish(env, make_entry(kind, owner_name, name, desc, nullptr,
                                   owner.cls(), nullptr, fid, owner, false));
}

ResolutionHandle resolve_super_method_cached(JNIEnv* env,
                                             const char* declaring_name,
                                             const char* owner_name,
                                             const char* name,
                                             const char* desc) noexcept {
    if (env == nullptr || declaring_name == nullptr ||
        owner_name == nullptr || name == nullptr || desc == nullptr) {
        return ResolutionHandle();
    }
    if (ResolutionHandle hit =
            cache_lookup(env, ResolutionKind::kMethodSuper, declaring_name,
                         owner_name, name, desc)) {
        return hit;
    }
    const ResolutionHandle owner = resolve_class_cached(env, owner_name);
    if (!owner) {
        return ResolutionHandle();
    }
    // Interface default calls (Interface.super.m()) dispatch on
    // the owner, which is the interface itself.
    if (class_is_interface(env, owner.cls())) {
        jmethodID mid = env->GetMethodID(owner.cls(), name, desc);
        if (mid == nullptr) {
            return ResolutionHandle();
        }
        return publish(env,
                       make_entry(ResolutionKind::kMethodSuper, declaring_name,
                                  owner_name, name, desc, owner.cls(), mid,
                                  nullptr, owner, false));
    }
    // DEX super dispatch starts at the superclass of the
    // declaring class of the executing method, not at the
    // reference owner: the owner may name an abstract ancestor
    // above the concrete implementation, and GetMethodID on it
    // returns the abstract declaration, so CallNonvirtual on the
    // owner throws AbstractMethodError even though a concrete
    // override sits between the declaring class and that
    // ancestor. Anchoring at the declaring class's superclass
    // finds the nearest implementation, matching ART.
    const ResolutionHandle declaring =
        resolve_class_cached(env, declaring_name);
    if (!declaring) {
        // Declaring class not loadable (yet): fall back to the
        // owner for this call only. The outcome could change
        // once the class loads, so it is not cached.
        env->ExceptionClear();
        jmethodID mid = env->GetMethodID(owner.cls(), name, desc);
        if (mid == nullptr) {
            return ResolutionHandle();
        }
        return transient_handle(make_entry(ResolutionKind::kMethodSuper,
                                           declaring_name, owner_name, name,
                                           desc, owner.cls(), mid, nullptr,
                                           owner, false));
    }
    jclass super_local = env->GetSuperclass(declaring.cls());
    if (super_local == nullptr) {
        // Declaring class has no superclass (Object or an
        // interface): dispatch on the owner, deterministically.
        if (env->ExceptionCheck() == JNI_TRUE) {
            env->ExceptionClear();
        }
        jmethodID mid = env->GetMethodID(owner.cls(), name, desc);
        if (mid == nullptr) {
            return ResolutionHandle();
        }
        return publish(env,
                       make_entry(ResolutionKind::kMethodSuper, declaring_name,
                                  owner_name, name, desc, owner.cls(), mid,
                                  nullptr, owner, false));
    }
    jmethodID mid = env->GetMethodID(super_local, name, desc);
    if (mid == nullptr) {
        // Superclass anchoring found nothing (stale declaring
        // class metadata); retry on the reference owner for this
        // call only, uncached, as the failure may be transient.
        env->ExceptionClear();
        env->DeleteLocalRef(super_local);
        mid = env->GetMethodID(owner.cls(), name, desc);
        if (mid == nullptr) {
            return ResolutionHandle();
        }
        return transient_handle(make_entry(ResolutionKind::kMethodSuper,
                                           declaring_name, owner_name, name,
                                           desc, owner.cls(), mid, nullptr,
                                           owner, false));
    }
    jclass global = static_cast<jclass>(env->NewGlobalRef(super_local));
    env->DeleteLocalRef(super_local);
    if (global == nullptr) {
        return ResolutionHandle();
    }
    return publish(env, make_entry(ResolutionKind::kMethodSuper,
                                   declaring_name, owner_name, name, desc,
                                   global, mid, nullptr, ResolutionHandle(),
                                   true));
}

namespace {
std::atomic<std::uint64_t> g_cache_epoch{1};
std::atomic<void (*)() noexcept> g_tls_flush_hook{nullptr};
}  // namespace

std::uint64_t resolution_cache_epoch() noexcept {
    return g_cache_epoch.load(std::memory_order_acquire);
}

void register_thread_local_flush_hook(void (*hook)() noexcept) noexcept {
    g_tls_flush_hook.store(hook, std::memory_order_release);
}

void clear_resolution_cache(JNIEnv* env) noexcept {
    g_cache_epoch.fetch_add(1, std::memory_order_acq_rel);
    if (auto hook = g_tls_flush_hook.load(std::memory_order_acquire)) {
        hook();
    }
    std::vector<ResolutionEntry*> victims;
    for (Shard& shard : store().shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        for (Shard::Slot& slot : shard.slots) {
            if (slot.entry != nullptr) {
                victims.push_back(slot.entry);
                slot.entry = nullptr;
            }
        }
        shard.used = 0;
        shard.lru.clear();
        shard.hits = 0;
        shard.misses = 0;
        shard.evictions = 0;
    }
    for (ResolutionEntry* victim : victims) {
        victim->release();
    }
    drain_retired(env);
}

ResolutionCacheStats resolution_cache_stats() noexcept {
    ResolutionCacheStats stats;
    for (Shard& shard : store().shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        stats.entries += shard.used;
        stats.hits += shard.hits;
        stats.misses += shard.misses;
        stats.evictions += shard.evictions;
    }
    return stats;
}

void set_resolution_cache_capacity(std::size_t total_entries) noexcept {
    store().capacity.store(total_entries, std::memory_order_relaxed);
}

}  // namespace shield::runtime
