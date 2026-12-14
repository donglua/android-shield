// Resolution cache behavior: hit accounting, loader-generation
// isolation, failure non-caching, capacity eviction with handle
// lifetime, invoke-super anchoring, table stress, and concurrent
// resolution (same-key races, mixed kinds, eviction/clear and
// loader-generation switches under load, concurrent failures,
// and capacity bounds under pressure). Each test uses a fresh
// mock harness, whose constructor clears the process-wide cache.

#include <shield/resolution_cache.hpp>
#include <shield/runtime_state.hpp>

#include <atomic>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include <mock_jni_env.hpp>

namespace {

#define CHECK(cond)                                                    \
    do {                                                               \
        if (!(cond)) {                                                 \
            std::cerr << "Check failed at line " << __LINE__ << ": "   \
                      << #cond << '\n';                                \
            return 1;                                                  \
        }                                                              \
    } while (0)

using shield::runtime::clear_resolution_cache;
using shield::runtime::ResolutionHandle;
using shield::runtime::resolution_cache_stats;
using shield::runtime::resolve_class_cached;
using shield::runtime::resolve_field_cached;
using shield::runtime::resolve_method_cached;
using shield::runtime::resolve_super_method_cached;
using shield::runtime::set_resolution_cache_capacity;

std::string class_name(jclass cls) {
    auto* mock_cls = static_cast<shield::testing::MockClassObject*>(cls);
    return mock_cls != nullptr ? mock_cls->name : "";
}

// Releases all workers at once so first-touch races actually
// contend instead of serializing on thread creation.
struct StartGate {
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};

    void wait() {
        ready.fetch_add(1, std::memory_order_acq_rel);
        while (!go.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
    }
    void release_when_ready(int participants) {
        while (ready.load(std::memory_order_acquire) < participants) {
            std::this_thread::yield();
        }
        go.store(true, std::memory_order_release);
    }
};

// Capacity is process-wide and survives harness resets; restore
// the default even when a check fails midway.
struct CapacityGuard {
    explicit CapacityGuard(std::size_t capacity) {
        set_resolution_cache_capacity(capacity);
    }
    ~CapacityGuard() { set_resolution_cache_capacity(8192); }
    CapacityGuard(const CapacityGuard&) = delete;
    CapacityGuard& operator=(const CapacityGuard&) = delete;
};

// State for the failing-FindClass override in the concurrent
// failure test; JNI function pointers carry no closure, so the
// test publishes it through this slot for its duration.
struct FailureContext {
    std::atomic<bool> fail{true};
    std::atomic<bool> throw_on_fail{false};
    std::atomic<std::size_t> attempts{0};
};

FailureContext*& failure_context() {
    static FailureContext* context = nullptr;
    return context;
}

// Bounded wait for worker progress, so a main-thread action
// (clear, loader switch) is known to overlap live resolution.
bool wait_for_progress(const std::atomic<std::size_t>& counter,
                       std::size_t target) {
    for (int spin = 0; spin < 2000000; ++spin) {
        if (counter.load(std::memory_order_acquire) >= target) {
            return true;
        }
        std::this_thread::yield();
    }
    return counter.load(std::memory_order_acquire) >= target;
}

int test_repeated_resolution_hits() {
    shield::testing::MockJniHarness jni;
    for (int i = 0; i < 100; ++i) {
        CHECK(resolve_class_cached(&jni.env, "x/A"));
        CHECK(resolve_method_cached(&jni.env, false, "x/A", "id", "(I)I"));
        CHECK(resolve_method_cached(&jni.env, true, "x/A", "id", "(I)I"));
        CHECK(resolve_field_cached(&jni.env, false, "x/A", "value", "I"));
        CHECK(resolve_field_cached(&jni.env, true, "x/A", "count", "I"));
    }
    // One resolution per distinct member, however often asked.
    CHECK(jni.state.find_class_calls == 1);
    CHECK(jni.state.get_method_id_calls == 1);
    CHECK(jni.state.get_static_method_id_calls == 1);
    CHECK(jni.state.get_field_id_calls == 1);
    CHECK(jni.state.get_static_field_id_calls == 1);
    CHECK(jni.state.live_local_refs == 0);
    const auto stats = resolution_cache_stats();
    CHECK(stats.entries == 5);
    CHECK(stats.misses == 5);
    // 99 hits per member, plus the owner-class lookup inside
    // each of the four member misses.
    CHECK(stats.hits == 499);
    return 0;
}

int test_loader_generation_isolation() {
    shield::testing::MockJniHarness jni;
    CHECK(resolve_class_cached(&jni.env, "x/A"));
    CHECK(jni.state.find_class_calls == 1);

    // A loader change must not serve the previous loader's class.
    jobject loader = jni.make_object();
    shield::runtime::set_app_class_loader(&jni.env, loader);
    CHECK(resolve_class_cached(&jni.env, "x/A"));
    CHECK(jni.state.find_class_calls == 2);
    // Stale-generation entries are swept, not pinned.
    CHECK(resolution_cache_stats().entries == 1);

    shield::runtime::set_app_class_loader(&jni.env, nullptr);
    CHECK(resolve_class_cached(&jni.env, "x/A"));
    CHECK(jni.state.find_class_calls == 3);
    CHECK(resolution_cache_stats().entries == 1);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_failure_not_cached() {
    shield::testing::MockJniHarness jni;
    jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/Missing") == 0) {
            auto* st = shield::testing::mock_state_slot();
            ++st->find_class_calls;
            st->has_exception = true;
            st->exception_class = "java/lang/NoClassDefFoundError";
            return nullptr;
        }
        return shield::testing::detail::find_class(env, name);
    };
    for (int i = 0; i < 3; ++i) {
        CHECK(!resolve_class_cached(&jni.env, "x/Missing"));
        CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
        jni.env.ExceptionClear();
        CHECK(!resolve_method_cached(&jni.env, false, "x/Missing", "id",
                                     "()V"));
        CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
        jni.env.ExceptionClear();
    }
    // Every attempt re-resolves and rethrows; nothing is cached.
    CHECK(jni.state.find_class_calls == 6);
    CHECK(resolution_cache_stats().entries == 0);
    return 0;
}

int test_eviction_and_handle_lifetime() {
    shield::testing::MockJniHarness jni;
    set_resolution_cache_capacity(16);  // one entry per shard
    ResolutionHandle keep = resolve_class_cached(&jni.env, "x/Keep");
    CHECK(keep);
    for (int i = 0; i < 200; ++i) {
        const std::string name = "x/C" + std::to_string(i);
        CHECK(resolve_class_cached(&jni.env, name.c_str()));
    }
    const auto stats = resolution_cache_stats();
    CHECK(stats.entries <= 16);
    CHECK(stats.evictions > 0);
    // The held handle keeps its entry and class alive past
    // eviction and past a full clear.
    CHECK(class_name(keep.cls()) == "x/Keep");
    clear_resolution_cache(&jni.env);
    CHECK(resolution_cache_stats().entries == 0);
    CHECK(class_name(keep.cls()) == "x/Keep");
    keep.reset();
    // Retired global references drain on the next cache call.
    CHECK(resolve_class_cached(&jni.env, "x/After"));
    CHECK(jni.state.live_local_refs == 0);
    set_resolution_cache_capacity(8192);
    return 0;
}

int test_super_resolution_cached() {
    shield::testing::MockJniHarness jni;
    jni.state.superclass_by_name["x/Sub"] = "x/Mid";
    jni.state.interface_classes.insert("x/Factory");

    // Abstract-owner anchoring: dispatch class is the declaring
    // class's superclass, resolved once.
    for (int i = 0; i < 10; ++i) {
        const ResolutionHandle handle = resolve_super_method_cached(
            &jni.env, "x/Sub", "x/AbstractBase", "value", "()I");
        CHECK(handle);
        CHECK(class_name(handle.cls()) == "x/Mid");
    }
    // isInterface + anchored GetMethodID, once each.
    CHECK(jni.state.get_method_id_calls == 2);
    CHECK(jni.state.get_superclass_calls == 1);

    // Interface default: dispatch stays on the owner interface.
    const std::size_t before = jni.state.get_method_id_calls;
    for (int i = 0; i < 10; ++i) {
        const ResolutionHandle handle = resolve_super_method_cached(
            &jni.env, "x/Impl", "x/Factory", "create", "()I");
        CHECK(handle);
        CHECK(class_name(handle.cls()) == "x/Factory");
    }
    CHECK(jni.state.get_method_id_calls == before + 1);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_table_stress() {
    shield::testing::MockJniHarness jni;
    constexpr int kCount = 5000;
    for (int i = 0; i < kCount; ++i) {
        const std::string name = "x/S" + std::to_string(i);
        const ResolutionHandle handle =
            resolve_class_cached(&jni.env, name.c_str());
        CHECK(handle);
        CHECK(class_name(handle.cls()) == name);
    }
    CHECK(jni.state.find_class_calls == kCount);
    // Second pass: all hits, probe chains intact after growth.
    for (int i = 0; i < kCount; ++i) {
        const std::string name = "x/S" + std::to_string(i);
        const ResolutionHandle handle =
            resolve_class_cached(&jni.env, name.c_str());
        CHECK(handle);
        CHECK(class_name(handle.cls()) == name);
    }
    CHECK(jni.state.find_class_calls == kCount);
    CHECK(resolution_cache_stats().entries == kCount);

    // Shrink capacity and churn: backward-shift deletion under
    // constant eviction must keep remaining entries findable.
    set_resolution_cache_capacity(256);
    for (int i = 0; i < kCount; ++i) {
        const std::string name = "x/T" + std::to_string(i);
        CHECK(resolve_class_cached(&jni.env, name.c_str()));
    }
    CHECK(resolution_cache_stats().entries <= 256);
    const ResolutionHandle recent =
        resolve_class_cached(&jni.env, "x/T4999");
    CHECK(recent);
    CHECK(class_name(recent.cls()) == "x/T4999");
    set_resolution_cache_capacity(8192);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_concurrent_resolution() {
    shield::testing::MockJniHarness jni;
    constexpr int kThreads = 8;
    constexpr int kOwners = 64;
    constexpr int kRounds = 200;
    std::vector<std::thread> threads;
    std::atomic<int> failures{0};
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            for (int round = 0; round < kRounds; ++round) {
                for (int i = 0; i < kOwners; ++i) {
                    const std::string owner = "x/W" + std::to_string(i);
                    const ResolutionHandle handle = resolve_method_cached(
                        &jni.env, false, owner.c_str(), "id", "(I)I");
                    if (!handle || class_name(handle.cls()) != owner) {
                        ++failures;
                    }
                }
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    CHECK(failures == 0);
    // One class entry and one method entry per owner, however
    // many threads raced to publish them.
    CHECK(resolution_cache_stats().entries == 2 * kOwners);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_concurrent_same_key_race() {
    shield::testing::MockJniHarness jni;
    constexpr int kThreads = 16;
    constexpr int kRounds = 500;
    StartGate gate;
    std::atomic<int> failures{0};
    std::vector<jclass> seen_cls(kThreads, nullptr);
    std::vector<jmethodID> seen_mid(kThreads, nullptr);
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            gate.wait();
            for (int round = 0; round < kRounds; ++round) {
                const ResolutionHandle cls =
                    resolve_class_cached(&jni.env, "x/Same");
                const ResolutionHandle method = resolve_method_cached(
                    &jni.env, false, "x/Same", "id", "(I)I");
                if (!cls || !method || class_name(cls.cls()) != "x/Same" ||
                    method.cls() != cls.cls() || method.mid() == nullptr) {
                    ++failures;
                    continue;
                }
                if (round == 0) {
                    seen_cls[t] = cls.cls();
                    seen_mid[t] = method.mid();
                } else if (seen_cls[t] != cls.cls() ||
                           seen_mid[t] != method.mid()) {
                    ++failures;
                }
            }
        });
    }
    gate.release_when_ready(kThreads);
    for (auto& thread : threads) {
        thread.join();
    }
    CHECK(failures == 0);
    // Every racer observes the one published entry per key:
    // identical class and method ID, exactly two entries.
    for (int t = 1; t < kThreads; ++t) {
        CHECK(seen_cls[t] == seen_cls[0]);
        CHECK(seen_mid[t] == seen_mid[0]);
    }
    const auto stats = resolution_cache_stats();
    CHECK(stats.entries == 2);
    // Losers of the publish race may each have resolved once,
    // but never more than one resolution per thread per key.
    CHECK(jni.state.find_class_calls >= 1);
    CHECK(jni.state.find_class_calls <=
          static_cast<std::size_t>(kThreads));
    CHECK(jni.state.get_method_id_calls >= 1);
    CHECK(jni.state.get_method_id_calls <=
          static_cast<std::size_t>(kThreads));
    CHECK(stats.misses >= 2);
    CHECK(stats.misses <= static_cast<std::size_t>(2 * kThreads));
    // Every call accounted as a hit or a miss (the owner lookup
    // inside a method miss adds at most one extra hit per miss).
    const std::size_t calls =
        static_cast<std::size_t>(2 * kThreads * kRounds);
    CHECK(stats.hits + stats.misses >= calls);
    CHECK(stats.hits + stats.misses <= calls + stats.misses);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_concurrent_mixed_kinds_same_owner() {
    shield::testing::MockJniHarness jni;
    constexpr int kThreads = 8;
    constexpr int kRounds = 200;
    StartGate gate;
    std::atomic<int> failures{0};
    auto resolve_all = [&]() -> bool {
        const ResolutionHandle cls =
            resolve_class_cached(&jni.env, "x/Mixed");
        const ResolutionHandle method = resolve_method_cached(
            &jni.env, false, "x/Mixed", "id", "(I)I");
        const ResolutionHandle static_method = resolve_method_cached(
            &jni.env, true, "x/Mixed", "id", "(I)I");
        const ResolutionHandle field =
            resolve_field_cached(&jni.env, false, "x/Mixed", "value", "I");
        const ResolutionHandle static_field =
            resolve_field_cached(&jni.env, true, "x/Mixed", "count", "I");
        const ResolutionHandle super = resolve_super_method_cached(
            &jni.env, "x/MixedSub", "x/Mixed", "value", "()I");
        return cls && method && static_method && field && static_field &&
               super && class_name(cls.cls()) == "x/Mixed" &&
               class_name(method.cls()) == "x/Mixed" &&
               class_name(static_method.cls()) == "x/Mixed" &&
               class_name(field.cls()) == "x/Mixed" &&
               class_name(static_field.cls()) == "x/Mixed" &&
               // No superclass registered for x/MixedSub, so super
               // dispatch anchors at java/lang/Object.
               class_name(super.cls()) == "java/lang/Object" &&
               method.mid() != nullptr && static_method.mid() != nullptr &&
               field.fid() != nullptr && static_field.fid() != nullptr &&
               super.mid() != nullptr;
    };
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            gate.wait();
            for (int round = 0; round < kRounds; ++round) {
                if (!resolve_all()) {
                    ++failures;
                }
            }
        });
    }
    gate.release_when_ready(kThreads);
    for (auto& thread : threads) {
        thread.join();
    }
    CHECK(failures == 0);
    // Distinct kinds on one owner are distinct keys: a second
    // pass resolves nothing new and publishes nothing new.
    const auto stats = resolution_cache_stats();
    const std::size_t find_calls = jni.state.find_class_calls;
    const std::size_t method_calls = jni.state.get_method_id_calls;
    CHECK(resolve_all());
    CHECK(resolution_cache_stats().entries == stats.entries);
    CHECK(jni.state.find_class_calls == find_calls);
    CHECK(jni.state.get_method_id_calls == method_calls);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_concurrent_eviction_with_inflight_handles() {
    shield::testing::MockJniHarness jni;
    const CapacityGuard capacity(16);  // one entry per shard
    constexpr int kHeld = 24;
    std::vector<ResolutionHandle> held;
    for (int i = 0; i < kHeld; ++i) {
        const std::string name = "x/Held" + std::to_string(i);
        held.push_back(resolve_class_cached(&jni.env, name.c_str()));
        CHECK(held.back());
    }
    std::atomic<int> failures{0};
    std::atomic<bool> churn_done{false};
    std::vector<std::thread> threads;
    // Churn: far more distinct keys than capacity, keeping a
    // ring of in-flight handles that eviction must not break.
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t] {
            std::vector<ResolutionHandle> ring(8);
            std::vector<std::string> ring_names(8);
            for (int i = 0; i < 3000; ++i) {
                const std::string name = "x/Churn" + std::to_string(t) +
                                         "_" + std::to_string(i);
                ResolutionHandle handle =
                    resolve_class_cached(&jni.env, name.c_str());
                if (!handle || class_name(handle.cls()) != name) {
                    ++failures;
                    continue;
                }
                const std::size_t slot = static_cast<std::size_t>(i) % 8;
                ring[slot] = handle;
                ring_names[slot] = name;
                if (i % 256 == 0) {
                    for (std::size_t s = 0; s < ring.size(); ++s) {
                        if (ring[s] &&
                            class_name(ring[s].cls()) != ring_names[s]) {
                            ++failures;
                        }
                    }
                }
            }
        });
    }
    // Readers copy and release the pre-held handles throughout
    // the churn; copies share ownership with the originals.
    std::vector<std::thread> readers;
    for (int t = 0; t < 2; ++t) {
        readers.emplace_back([&] {
            while (!churn_done.load(std::memory_order_acquire)) {
                for (int i = 0; i < kHeld; ++i) {
                    const ResolutionHandle copy =
                        held[static_cast<std::size_t>(i)];
                    if (!copy || class_name(copy.cls()) !=
                                     "x/Held" + std::to_string(i)) {
                        ++failures;
                    }
                }
                std::this_thread::yield();
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    churn_done.store(true, std::memory_order_release);
    for (auto& thread : readers) {
        thread.join();
    }
    CHECK(failures == 0);
    const auto stats = resolution_cache_stats();
    CHECK(stats.entries <= 16);
    CHECK(stats.evictions > 0);
    for (int i = 0; i < kHeld; ++i) {
        CHECK(class_name(held[static_cast<std::size_t>(i)].cls()) ==
              "x/Held" + std::to_string(i));
    }
    held.clear();
    // Retired global references drain on the next cache call.
    CHECK(resolve_class_cached(&jni.env, "x/AfterEviction"));
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_concurrent_clear_with_inflight_handles() {
    shield::testing::MockJniHarness jni;
    ResolutionHandle keep = resolve_class_cached(&jni.env, "x/KeepClear");
    CHECK(keep);
    constexpr int kThreads = 6;
    constexpr int kRounds = 2000;
    StartGate gate;
    std::atomic<int> failures{0};
    std::atomic<std::size_t> progress{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            gate.wait();
            for (int round = 0; round < kRounds; ++round) {
                const ResolutionHandle shared =
                    resolve_class_cached(&jni.env, "x/SharedClear");
                const std::string name = "x/Clear" + std::to_string(t) +
                                         "_" + std::to_string(round % 64);
                const ResolutionHandle own =
                    resolve_class_cached(&jni.env, name.c_str());
                if (!shared || !own ||
                    class_name(shared.cls()) != "x/SharedClear" ||
                    class_name(own.cls()) != name) {
                    ++failures;
                }
                progress.fetch_add(1, std::memory_order_acq_rel);
            }
        });
    }
    gate.release_when_ready(kThreads);
    // Clear repeatedly, each time known to overlap live workers.
    for (int i = 0; i < 50; ++i) {
        const std::size_t target =
            progress.load(std::memory_order_acquire) + 20;
        clear_resolution_cache(&jni.env);
        if (!wait_for_progress(progress, target)) {
            break;  // workers finished; remaining clears add nothing
        }
    }
    for (auto& thread : threads) {
        thread.join();
    }
    CHECK(failures == 0);
    CHECK(class_name(keep.cls()) == "x/KeepClear");
    CHECK(resolve_class_cached(&jni.env, "x/SharedClear"));
    clear_resolution_cache(&jni.env);
    CHECK(resolution_cache_stats().entries == 0);
    CHECK(class_name(keep.cls()) == "x/KeepClear");
    keep.reset();
    CHECK(resolve_class_cached(&jni.env, "x/AfterClear"));
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_loader_generation_switch_concurrent() {
    shield::testing::MockJniHarness jni;
    jobject loader_a = jni.make_object();
    jobject loader_b = jni.make_object();
    constexpr int kThreads = 8;
    StartGate gate;
    std::atomic<int> failures{0};
    std::atomic<bool> stop{false};
    std::atomic<std::size_t> progress{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            gate.wait();
            while (!stop.load(std::memory_order_acquire)) {
                const ResolutionHandle cls =
                    resolve_class_cached(&jni.env, "x/Gen");
                const ResolutionHandle method = resolve_method_cached(
                    &jni.env, false, "x/Gen", "id", "(I)I");
                if (!cls || !method || class_name(cls.cls()) != "x/Gen" ||
                    class_name(method.cls()) != "x/Gen" ||
                    method.mid() == nullptr) {
                    ++failures;
                }
                progress.fetch_add(1, std::memory_order_acq_rel);
            }
        });
    }
    gate.release_when_ready(kThreads);
    CHECK(wait_for_progress(progress, 100));
    // Flip the loader generation while resolutions are in
    // flight; each flip is followed by known worker progress.
    const jobject loaders[] = {loader_a, loader_b, nullptr};
    for (int cycle = 0; cycle < 60; ++cycle) {
        const std::size_t target =
            progress.load(std::memory_order_acquire) + 50;
        shield::runtime::set_app_class_loader(
            &jni.env, loaders[cycle % 3]);
        CHECK(wait_for_progress(progress, target));
    }
    stop.store(true, std::memory_order_release);
    for (auto& thread : threads) {
        thread.join();
    }
    CHECK(failures == 0);
    // Once quiesced, a fresh generation holds only its own
    // entries: stale generations are swept, not pinned.
    shield::runtime::set_app_class_loader(&jni.env, loader_a);
    CHECK(resolve_class_cached(&jni.env, "x/Gen"));
    CHECK(resolve_method_cached(&jni.env, false, "x/Gen", "id", "(I)I"));
    CHECK(resolution_cache_stats().entries == 2);
    shield::runtime::set_app_class_loader(&jni.env, nullptr);
    CHECK(resolve_class_cached(&jni.env, "x/Gen"));
    CHECK(resolution_cache_stats().entries == 1);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_concurrent_failure_not_cached() {
    shield::testing::MockJniHarness jni;
    // The mock exception state is shared, while a real VM keeps
    // it per thread; concurrent attempts therefore only count
    // resolutions here, and the pending-exception contract is
    // checked single-threaded below.
    FailureContext context;
    jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/Missing") == 0) {
            FailureContext* ctx = failure_context();
            ++ctx->attempts;
            if (ctx->fail.load(std::memory_order_acquire)) {
                if (ctx->throw_on_fail.load(std::memory_order_acquire)) {
                    auto* st = shield::testing::mock_state_slot();
                    st->has_exception = true;
                    st->exception_class = "java/lang/NoClassDefFoundError";
                }
                return nullptr;
            }
        }
        return shield::testing::detail::find_class(env, name);
    };
    failure_context() = &context;
    constexpr int kThreads = 8;
    constexpr int kRounds = 250;
    StartGate gate;
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            gate.wait();
            for (int round = 0; round < kRounds; ++round) {
                if (resolve_class_cached(&jni.env, "x/Missing") ||
                    resolve_method_cached(&jni.env, false, "x/Missing",
                                          "id", "()V")) {
                    ++failures;
                }
            }
        });
    }
    gate.release_when_ready(kThreads);
    for (auto& thread : threads) {
        thread.join();
    }
    CHECK(failures == 0);
    // Every concurrent attempt re-resolved; nothing was cached
    // and no failure was shared or swallowed.
    CHECK(context.attempts ==
          static_cast<std::size_t>(2 * kThreads * kRounds));
    CHECK(resolution_cache_stats().entries == 0);

    // The pending-exception contract, single-threaded.
    context.throw_on_fail.store(true, std::memory_order_release);
    CHECK(!resolve_class_cached(&jni.env, "x/Missing"));
    CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
    jni.env.ExceptionClear();
    context.throw_on_fail.store(false, std::memory_order_release);

    // A later success is not poisoned by the failures and then
    // caches normally.
    context.fail.store(false, std::memory_order_release);
    const std::size_t attempts_before = context.attempts.load();
    for (int i = 0; i < 10; ++i) {
        CHECK(resolve_class_cached(&jni.env, "x/Missing"));
    }
    CHECK(context.attempts == attempts_before + 1);
    CHECK(resolve_method_cached(&jni.env, false, "x/Missing", "id", "()V"));
    CHECK(resolution_cache_stats().entries == 2);
    failure_context() = nullptr;
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_capacity_pressure_concurrent() {
    shield::testing::MockJniHarness jni;
    const CapacityGuard capacity(64);
    constexpr int kThreads = 8;
    constexpr int kRounds = 4000;
    StartGate gate;
    std::atomic<int> failures{0};
    std::atomic<int> bound_violations{0};
    std::atomic<bool> workers_done{false};
    // The entry count must respect the capacity at every
    // observable instant, not only after the churn settles.
    std::thread sampler([&] {
        while (!workers_done.load(std::memory_order_acquire)) {
            if (resolution_cache_stats().entries > 64) {
                ++bound_violations;
            }
            std::this_thread::yield();
        }
    });
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            gate.wait();
            for (int i = 0; i < kRounds; ++i) {
                const std::string name = "x/Pressure" + std::to_string(t) +
                                         "_" + std::to_string(i);
                const ResolutionHandle handle =
                    resolve_class_cached(&jni.env, name.c_str());
                if (!handle || class_name(handle.cls()) != name) {
                    ++failures;
                }
                if (i % 64 == 0) {
                    const ResolutionHandle hot =
                        resolve_class_cached(&jni.env, "x/Hot");
                    if (!hot || class_name(hot.cls()) != "x/Hot") {
                        ++failures;
                    }
                }
            }
        });
    }
    gate.release_when_ready(kThreads);
    for (auto& thread : threads) {
        thread.join();
    }
    workers_done.store(true, std::memory_order_release);
    sampler.join();
    CHECK(failures == 0);
    CHECK(bound_violations == 0);
    const auto stats = resolution_cache_stats();
    CHECK(stats.entries > 0);
    CHECK(stats.entries <= 64);
    CHECK(stats.evictions > 0);
    // A hot key evicted under pressure simply re-resolves.
    CHECK(resolve_class_cached(&jni.env, "x/Hot"));
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_capacity_floor_bounds_entries() {
    shield::testing::MockJniHarness jni;
    // Capacities below the shard count still bound the cache
    // (one entry per shard at minimum) instead of disabling
    // the bound or the cache.
    for (const std::size_t capacity :
         {std::size_t{0}, std::size_t{1}, std::size_t{17},
          std::size_t{32}}) {
        const CapacityGuard guard(capacity);
        clear_resolution_cache(&jni.env);
        for (int i = 0; i < 200; ++i) {
            const std::string name = "x/Floor" + std::to_string(i);
            const ResolutionHandle handle =
                resolve_class_cached(&jni.env, name.c_str());
            CHECK(handle);
            CHECK(class_name(handle.cls()) == name);
        }
        const std::size_t bound = capacity < 16 ? 16 : capacity;
        const auto stats = resolution_cache_stats();
        CHECK(stats.entries >= 1);
        CHECK(stats.entries <= bound);
        CHECK(stats.evictions > 0);
    }
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_app_loader_fallback_cnf_becomes_ncdfe() {
    shield::testing::MockJniHarness jni;
    jobject loader = jni.make_object();
    shield::runtime::set_app_class_loader(&jni.env, loader);
    std::size_t optional_find_calls = 0;
    // Keep counter accessible without capturing in JNI function pointer.
    static std::size_t* find_counter = nullptr;
    find_counter = &optional_find_calls;

    jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/OptionalExt") == 0) {
            ++(*find_counter);
            shield::testing::detail::raise_typed(
                "java/lang/NoClassDefFoundError", name);
            return nullptr;
        }
        return shield::testing::detail::find_class(env, name);
    };
    jni.jni_table.CallStaticObjectMethodA = [](JNIEnv*, jclass, jmethodID,
                                               const jvalue*) -> jobject {
        shield::testing::detail::raise_typed("java/lang/ClassNotFoundException",
                                             "x.OptionalExt");
        return nullptr;
    };

    for (int i = 0; i < 2; ++i) {
        CHECK(!resolve_class_cached(&jni.env, "x/OptionalExt"));
        CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
        CHECK(jni.state.exception_class == "java/lang/NoClassDefFoundError");
        jni.env.ExceptionClear();
    }
    CHECK(optional_find_calls == 2);
    shield::runtime::set_app_class_loader(&jni.env, nullptr);
    find_counter = nullptr;
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_app_loader_fallback_synthesizes_ncdfe_when_find_exc_missing() {
    shield::testing::MockJniHarness jni;
    jobject loader = jni.make_object();
    shield::runtime::set_app_class_loader(&jni.env, loader);

    jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/OptionalExt") == 0) {
            return nullptr;  // no exception set by FindClass
        }
        return shield::testing::detail::find_class(env, name);
    };
    jni.jni_table.CallStaticObjectMethodA = [](JNIEnv*, jclass, jmethodID,
                                               const jvalue*) -> jobject {
        shield::testing::detail::raise_typed("java/lang/ClassNotFoundException",
                                             "x.OptionalExt");
        return nullptr;
    };

    CHECK(!resolve_class_cached(&jni.env, "x/OptionalExt"));
    CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
    CHECK(jni.state.exception_class == "java/lang/NoClassDefFoundError");
    jni.env.ExceptionClear();
    shield::runtime::set_app_class_loader(&jni.env, nullptr);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_app_loader_fallback_preserves_non_cnf_fallback_error() {
    shield::testing::MockJniHarness jni;
    jobject loader = jni.make_object();
    shield::runtime::set_app_class_loader(&jni.env, loader);

    jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/BadVerify") == 0) {
            shield::testing::detail::raise_typed(
                "java/lang/NoClassDefFoundError", name);
            return nullptr;
        }
        return shield::testing::detail::find_class(env, name);
    };
    jni.jni_table.CallStaticObjectMethodA = [](JNIEnv*, jclass, jmethodID,
                                               const jvalue*) -> jobject {
        shield::testing::detail::raise_typed("java/lang/VerifyError",
                                             "bad bytecode");
        return nullptr;
    };

    CHECK(!resolve_class_cached(&jni.env, "x/BadVerify"));
    CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
    CHECK(jni.state.exception_class == "java/lang/VerifyError");
    jni.env.ExceptionClear();
    shield::runtime::set_app_class_loader(&jni.env, nullptr);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_app_loader_fallback_skips_non_ncdfe_find_error() {
    shield::testing::MockJniHarness jni;
    jobject loader = jni.make_object();
    shield::runtime::set_app_class_loader(&jni.env, loader);
    static bool for_name_called = false;
    for_name_called = false;

    jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/ClinitBoom") == 0) {
            shield::testing::detail::raise_typed(
                "java/lang/ExceptionInInitializerError", "boom");
            return nullptr;
        }
        return shield::testing::detail::find_class(env, name);
    };
    jni.jni_table.CallStaticObjectMethodA = [](JNIEnv*, jclass, jmethodID,
                                               const jvalue*) -> jobject {
        for_name_called = true;
        return nullptr;
    };

    CHECK(!resolve_class_cached(&jni.env, "x/ClinitBoom"));
    CHECK(!for_name_called);
    CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
    CHECK(jni.state.exception_class ==
          "java/lang/ExceptionInInitializerError");
    jni.env.ExceptionClear();
    shield::runtime::set_app_class_loader(&jni.env, nullptr);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_app_loader_fallback_art_findclass_cnf_becomes_ncdfe() {
    shield::testing::MockJniHarness jni;
    jobject loader = jni.make_object();
    shield::runtime::set_app_class_loader(&jni.env, loader);
    std::size_t optional_find_calls = 0;
    static std::size_t* find_counter = nullptr;
    find_counter = &optional_find_calls;

    jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/OptionalExt") == 0) {
            ++(*find_counter);
            shield::testing::detail::raise_typed(
                "java/lang/ClassNotFoundException", "x.OptionalExt");
            return nullptr;
        }
        return shield::testing::detail::find_class(env, name);
    };
    jni.jni_table.CallStaticObjectMethodA = [](JNIEnv*, jclass, jmethodID,
                                               const jvalue*) -> jobject {
        shield::testing::detail::raise_typed("java/lang/ClassNotFoundException",
                                             "x.OptionalExt");
        return nullptr;
    };

    for (int i = 0; i < 2; ++i) {
        CHECK(!resolve_class_cached(&jni.env, "x/OptionalExt"));
        CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
        CHECK(jni.state.exception_class == "java/lang/NoClassDefFoundError");
        jni.env.ExceptionClear();
    }
    CHECK(optional_find_calls == 2);
    shield::runtime::set_app_class_loader(&jni.env, nullptr);
    find_counter = nullptr;
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_app_loader_fallback_art_findclass_cnf_recovers_via_app_loader() {
    shield::testing::MockJniHarness jni;
    jobject loader = jni.make_object();
    shield::runtime::set_app_class_loader(&jni.env, loader);

    jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/AppOnly") == 0) {
            shield::testing::detail::raise_typed(
                "java/lang/ClassNotFoundException", "x.AppOnly");
            return nullptr;
        }
        return shield::testing::detail::find_class(env, name);
    };
    jni.jni_table.CallStaticObjectMethodA = [](JNIEnv* env, jclass clazz,
                                               jmethodID,
                                               const jvalue*) -> jobject {
        auto* mock_cls = static_cast<shield::testing::MockClassObject*>(clazz);
        if (mock_cls != nullptr && mock_cls->name == "java/lang/Class") {
            return shield::testing::detail::find_class(env, "x/AppOnly");
        }
        return nullptr;
    };

    const ResolutionHandle cls = resolve_class_cached(&jni.env, "x/AppOnly");
    CHECK(cls);
    CHECK(class_name(cls.cls()) == "x/AppOnly");
    CHECK(jni.env.ExceptionCheck() == JNI_FALSE);
    shield::runtime::set_app_class_loader(&jni.env, nullptr);
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

}  // namespace

int main() {
    if (test_repeated_resolution_hits() != 0) return 1;
    if (test_loader_generation_isolation() != 0) return 1;
    if (test_failure_not_cached() != 0) return 1;
    if (test_eviction_and_handle_lifetime() != 0) return 1;
    if (test_super_resolution_cached() != 0) return 1;
    if (test_table_stress() != 0) return 1;
    if (test_concurrent_resolution() != 0) return 1;
    if (test_concurrent_same_key_race() != 0) return 1;
    if (test_concurrent_mixed_kinds_same_owner() != 0) return 1;
    if (test_concurrent_eviction_with_inflight_handles() != 0) return 1;
    if (test_concurrent_clear_with_inflight_handles() != 0) return 1;
    if (test_loader_generation_switch_concurrent() != 0) return 1;
    if (test_concurrent_failure_not_cached() != 0) return 1;
    if (test_capacity_pressure_concurrent() != 0) return 1;
    if (test_capacity_floor_bounds_entries() != 0) return 1;
    if (test_app_loader_fallback_cnf_becomes_ncdfe() != 0) return 1;
    if (test_app_loader_fallback_synthesizes_ncdfe_when_find_exc_missing() != 0) {
        return 1;
    }
    if (test_app_loader_fallback_preserves_non_cnf_fallback_error() != 0) {
        return 1;
    }
    if (test_app_loader_fallback_skips_non_ncdfe_find_error() != 0) return 1;
    if (test_app_loader_fallback_art_findclass_cnf_becomes_ncdfe() != 0) {
        return 1;
    }
    if (test_app_loader_fallback_art_findclass_cnf_recovers_via_app_loader() !=
        0) {
        return 1;
    }
    std::cout << "resolution_cache_test passed\n";
    return 0;
}
