#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace shield::container {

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
