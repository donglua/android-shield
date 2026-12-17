#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#ifndef SHIELD_PROFILE_HOT
#define SHIELD_PROFILE_HOT 0
#endif

namespace shield::prof {

struct HotMethodStat {
    std::uint32_t id = 0;
    std::uint64_t calls = 0;
    std::uint64_t total_ns = 0;
    std::uint64_t max_ns = 0;
    std::uint64_t total_steps = 0;
};

#if SHIELD_PROFILE_HOT

std::uint64_t monotonic_now_ns() noexcept;

void record_method_sample(std::uint32_t id,
                          std::uint64_t elapsed_ns,
                          std::uint64_t steps) noexcept;

// Snapshot up to `limit` entries sorted by total_ns descending.
std::vector<HotMethodStat> snapshot_top_methods(std::size_t limit = 20) noexcept;

// Reset all accumulated profiling samples.
void reset_hot_profiler() noexcept;

// Distinct-method capacity of the sample table.
constexpr std::size_t kHotProfilerCapacity = 262144;

// Samples dropped because the table was full (method not yet tracked).
// Non-zero means the Top-20 ranking may miss hot methods.
std::uint64_t dropped_sample_count() noexcept;

// Dump Top 20 hot methods (inclusive time) to logcat ("ShieldHotProf")
// on Android or stderr on host.
void dump_hot_methods_top20() noexcept;

// Check atomic dump timestamp and dump if >= ~5s elapsed.
void maybe_dump_hot_methods(std::uint64_t now_ns) noexcept;

class HotMethodScope {
public:
    HotMethodScope(std::uint32_t id, const std::size_t& steps_ref) noexcept
        : id_(id), start_ns_(monotonic_now_ns()), steps_ref_(steps_ref) {}

    ~HotMethodScope() noexcept {
        const std::uint64_t end_ns = monotonic_now_ns();
        const std::uint64_t elapsed =
            end_ns >= start_ns_ ? (end_ns - start_ns_) : 0;
        record_method_sample(id_, elapsed,
                             static_cast<std::uint64_t>(steps_ref_));
        maybe_dump_hot_methods(end_ns);
    }

    HotMethodScope(const HotMethodScope&) = delete;
    HotMethodScope& operator=(const HotMethodScope&) = delete;

private:
    std::uint32_t id_;
    std::uint64_t start_ns_;
    const std::size_t& steps_ref_;
};

#define SHIELD_HOT_PROF_SCOPE(id_expr, steps_expr) \
    ::shield::prof::HotMethodScope shield_hot_prof_scope_((id_expr), (steps_expr))

#else

#define SHIELD_HOT_PROF_SCOPE(id_expr, steps_expr) ((void)0)

#endif

}  // namespace shield::prof
