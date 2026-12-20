#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <shield/status.hpp>

namespace shield::container {

// Outcome of attempting to load the payload from an APK via direct mmap.
// Callers MUST distinguish channel unavailability (safe to fall back to the
// ClassLoader resource stream) from integrity/auth/container failures
// (fail-closed: never fall back to bypass verification).
enum class ApkLoadOutcome : std::uint8_t {
    kLoaded = 0,
    kUnavailable = 1,
    kIntegrityFailure = 2,
};

// Pure classification helper for the fail-closed fallback policy.
ApkLoadOutcome classify_apk_payload_load(bool entry_found,
                                         Status load_status) noexcept;

// Parse `/proc/self/maps` text to locate an installed APK path.
// Prefers an entry ending with `/base.apk` over split APKs, ignores
// ` (deleted)` mappings, and requires an absolute path ending with `.apk`.
bool find_base_apk_from_maps_text(std::string_view maps_text,
                                  std::string& out_path) noexcept;

// Read `/proc/self/maps` (bounded read, no exceptions) and locate the APK path.
bool find_base_apk_from_proc_maps(std::string& out_path) noexcept;

// Read-only mmap wrapper over an APK (ZIP archive) that locates a
// STORED entry by path without copying or decompressing the archive.
// Unmaps and closes the file descriptor deterministically on
// destruction or close().
class MappedApk {
public:
    MappedApk() noexcept = default;
    ~MappedApk() noexcept;

    MappedApk(const MappedApk&) = delete;
    MappedApk& operator=(const MappedApk&) = delete;

    MappedApk(MappedApk&& other) noexcept;
    MappedApk& operator=(MappedApk&& other) noexcept;

    bool open(const char* path) noexcept;
    void close() noexcept;

    bool is_open() const noexcept { return data_ != nullptr; }
    const std::uint8_t* data() const noexcept { return data_; }
    std::size_t size() const noexcept { return size_; }

    // Locate `entry_path` in the ZIP Central Directory, verify it is
    // STORED (compression method 0, compressed == uncompressed), and
    // resolve the Local File Header (including zipalign extra bytes)
    // to the exact data slice inside the mmap region.
    bool find_stored_entry(std::string_view entry_path,
                           const std::uint8_t*& out_ptr,
                           std::size_t& out_size) const noexcept;

private:
    int fd_ = -1;
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
};

}  // namespace shield::container
