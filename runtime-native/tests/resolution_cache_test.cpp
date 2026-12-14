// Resolution cache behavior: hit accounting, loader-generation
// isolation, failure non-caching, capacity eviction with handle
// lifetime, invoke-super anchoring, table stress, and concurrent
// resolution. Each test uses a fresh mock harness, whose
// constructor clears the process-wide cache.

#include <shield/resolution_cache.hpp>
#include <shield/runtime_state.hpp>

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

}  // namespace

int main() {
    if (test_repeated_resolution_hits() != 0) return 1;
    if (test_loader_generation_isolation() != 0) return 1;
    if (test_failure_not_cached() != 0) return 1;
    if (test_eviction_and_handle_lifetime() != 0) return 1;
    if (test_super_resolution_cached() != 0) return 1;
    if (test_table_stress() != 0) return 1;
    if (test_concurrent_resolution() != 0) return 1;
    std::cout << "resolution_cache_test passed\n";
    return 0;
}
