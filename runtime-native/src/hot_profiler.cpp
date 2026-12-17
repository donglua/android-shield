#include <shield/hot_profiler.hpp>

#if SHIELD_PROFILE_HOT

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <ctime>
#include <mutex>

#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace shield::prof {
namespace {

constexpr std::size_t kMaxBuckets = kHotProfilerCapacity;
constexpr std::size_t kFilterWords = 1024;  // 65,536-bit (8 KB) bloom filter.
constexpr std::size_t kFilterBits = kFilterWords * 64;
constexpr std::uint64_t kDumpIntervalNs = 5ULL * 1000ULL * 1000ULL * 1000ULL;

struct Bucket {
    std::uint32_t id = 0;
    bool occupied = false;
    std::uint64_t calls = 0;
    std::uint64_t total_ns = 0;
    std::uint64_t max_ns = 0;
    std::uint64_t total_steps = 0;
};

std::mutex& prof_mutex() noexcept {
    static std::mutex m;
    return m;
}

using BucketTable = Bucket[kMaxBuckets];

BucketTable& prof_buckets() noexcept {
    static Bucket buckets[kMaxBuckets]{};
    return buckets;
}

std::vector<std::size_t>& claimed_slots() noexcept {
    static std::vector<std::size_t> slots;
    return slots;
}

std::atomic<std::uint64_t> g_id_filter[kFilterWords]{};
std::atomic<bool> g_table_full{false};
std::atomic<std::uint64_t> g_dropped_samples{0};
std::atomic<std::uint64_t> g_last_dump_ns{0};

std::size_t filter_bit_a(std::uint32_t id) noexcept {
    return (static_cast<std::size_t>(id) * 2654435761u) & (kFilterBits - 1);
}

std::size_t filter_bit_b(std::uint32_t id) noexcept {
    std::uint32_t h = id ^ (id >> 16);
    h *= 0x7feb352du;
    h ^= h >> 15;
    return static_cast<std::size_t>(h) & (kFilterBits - 1);
}

void id_filter_insert(std::uint32_t id) noexcept {
    const std::size_t a = filter_bit_a(id);
    const std::size_t b = filter_bit_b(id);
    g_id_filter[a >> 6].fetch_or(std::uint64_t{1} << (a & 63),
                                  std::memory_order_release);
    g_id_filter[b >> 6].fetch_or(std::uint64_t{1} << (b & 63),
                                  std::memory_order_release);
}

bool id_filter_may_contain(std::uint32_t id) noexcept {
    const std::size_t a = filter_bit_a(id);
    const std::size_t b = filter_bit_b(id);
    const bool has_a =
        (g_id_filter[a >> 6].load(std::memory_order_acquire) &
         (std::uint64_t{1} << (a & 63))) != 0;
    const bool has_b =
        (g_id_filter[b >> 6].load(std::memory_order_acquire) &
         (std::uint64_t{1} << (b & 63))) != 0;
    return has_a && has_b;
}

std::size_t find_or_claim_bucket(Bucket (&buckets)[kMaxBuckets],
                                 std::uint32_t id) noexcept {
    const std::size_t mask = kMaxBuckets - 1;
    std::size_t idx = (static_cast<std::size_t>(id) * 2654435761u) & mask;
    for (std::size_t probe = 0; probe < kMaxBuckets; ++probe) {
        const std::size_t pos = (idx + probe) & mask;
        Bucket& b = buckets[pos];
        if (b.occupied && b.id == id) {
            return pos;
        }
        if (!b.occupied) {
            b.occupied = true;
            b.id = id;
            b.calls = 0;
            b.total_ns = 0;
            b.max_ns = 0;
            b.total_steps = 0;
            id_filter_insert(id);
            auto& slots = claimed_slots();
            slots.push_back(pos);
            if (slots.size() >= kMaxBuckets) {
                g_table_full.store(true, std::memory_order_release);
            }
            return pos;
        }
    }
    g_table_full.store(true, std::memory_order_release);
    return mask + 1;
}

}  // namespace

std::uint64_t monotonic_now_ns() noexcept {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<std::uint64_t>(ts.tv_nsec);
}

void record_method_sample(std::uint32_t id,
                          std::uint64_t elapsed_ns,
                          std::uint64_t steps) noexcept {
    // Fast-exit without locking or probing when the table is full and the
    // bloom filter proves `id` is not already tracked.
    if (g_table_full.load(std::memory_order_acquire) &&
        !id_filter_may_contain(id)) {
        g_dropped_samples.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    std::lock_guard<std::mutex> lock(prof_mutex());
    Bucket (&buckets)[kMaxBuckets] = prof_buckets();
    const std::size_t slot = find_or_claim_bucket(buckets, id);
    if (slot >= kMaxBuckets) {
        g_dropped_samples.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    Bucket& b = buckets[slot];
    ++b.calls;
    b.total_ns += elapsed_ns;
    if (elapsed_ns > b.max_ns) {
        b.max_ns = elapsed_ns;
    }
    b.total_steps += steps;
}

std::vector<HotMethodStat> snapshot_top_methods(std::size_t limit) noexcept {
    std::vector<HotMethodStat> out;
    {
        std::lock_guard<std::mutex> lock(prof_mutex());
        const Bucket (&buckets)[kMaxBuckets] = prof_buckets();
        const auto& slots = claimed_slots();
        out.reserve(slots.size() < 64 ? slots.size() : 64);
        for (const std::size_t pos : slots) {
            const Bucket& b = buckets[pos];
            if (b.occupied && b.calls > 0) {
                out.push_back(HotMethodStat{
                    b.id, b.calls, b.total_ns, b.max_ns, b.total_steps});
            }
        }
    }
    const auto hotter = [](const HotMethodStat& a, const HotMethodStat& b) {
        if (a.total_ns != b.total_ns) {
            return a.total_ns > b.total_ns;
        }
        return a.id < b.id;
    };
    if (out.size() > limit) {
        std::nth_element(out.begin(),
                         out.begin() + static_cast<std::ptrdiff_t>(limit),
                         out.end(), hotter);
        out.resize(limit);
    }
    std::sort(out.begin(), out.end(), hotter);
    return out;
}

void reset_hot_profiler() noexcept {
    std::lock_guard<std::mutex> lock(prof_mutex());
    Bucket (&buckets)[kMaxBuckets] = prof_buckets();
    auto& slots = claimed_slots();
    for (const std::size_t pos : slots) {
        buckets[pos] = Bucket{};
    }
    slots.clear();
    for (auto& word : g_id_filter) {
        word.store(0, std::memory_order_relaxed);
    }
    g_table_full.store(false, std::memory_order_release);
    g_dropped_samples.store(0, std::memory_order_relaxed);
    g_last_dump_ns.store(0, std::memory_order_relaxed);
}

std::uint64_t dropped_sample_count() noexcept {
    return g_dropped_samples.load(std::memory_order_relaxed);
}

void dump_hot_methods_top20() noexcept {
    const std::uint64_t dropped = dropped_sample_count();
    if (dropped > 0) {
#if defined(__ANDROID__)
        __android_log_print(
            ANDROID_LOG_WARN, "ShieldHotProf",
            "WARNING table_full capacity=%zu dropped_samples=%llu "
            "ranking may miss hot methods",
            kMaxBuckets, static_cast<unsigned long long>(dropped));
#else
        std::fprintf(stderr,
                     "[W/ShieldHotProf] WARNING table_full capacity=%zu "
                     "dropped_samples=%llu ranking may miss hot methods\n",
                     kMaxBuckets, static_cast<unsigned long long>(dropped));
#endif
    }
    const auto top = snapshot_top_methods(20);
    if (top.empty()) {
        return;
    }
    for (std::size_t i = 0; i < top.size(); ++i) {
        const HotMethodStat& s = top[i];
        const double total_ms = static_cast<double>(s.total_ns) / 1e6;
        const double max_ms = static_cast<double>(s.max_ns) / 1e6;
        const double avg_us =
            s.calls > 0
                ? (static_cast<double>(s.total_ns) / 1e3) /
                      static_cast<double>(s.calls)
                : 0.0;
#if defined(__ANDROID__)
        __android_log_print(
            ANDROID_LOG_INFO, "ShieldHotProf",
            "#%zu id=0x%06x calls=%llu total_ms=%.2f max_ms=%.2f avg_us=%.1f "
            "steps=%llu (inclusive)",
            i + 1, static_cast<unsigned>(s.id),
            static_cast<unsigned long long>(s.calls), total_ms, max_ms, avg_us,
            static_cast<unsigned long long>(s.total_steps));
#else
        std::fprintf(
            stderr,
            "[I/ShieldHotProf] #%zu id=0x%06x calls=%llu total_ms=%.2f "
            "max_ms=%.2f avg_us=%.1f steps=%llu (inclusive)\n",
            i + 1, static_cast<unsigned>(s.id),
            static_cast<unsigned long long>(s.calls), total_ms, max_ms, avg_us,
            static_cast<unsigned long long>(s.total_steps));
#endif
    }
}

void maybe_dump_hot_methods(std::uint64_t now_ns) noexcept {
    if (now_ns == 0) {
        return;
    }
    std::uint64_t last = g_last_dump_ns.load(std::memory_order_relaxed);
    if (last == 0) {
        g_last_dump_ns.compare_exchange_strong(last, now_ns,
                                               std::memory_order_relaxed);
        return;
    }
    if (now_ns < last || (now_ns - last) < kDumpIntervalNs) {
        return;
    }
    if (g_last_dump_ns.compare_exchange_strong(last, now_ns,
                                               std::memory_order_acq_rel)) {
        dump_hot_methods_top20();
    }
}

}  // namespace shield::prof

#endif
