#include <shield/apk_mmap.hpp>

#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace shield::container {
namespace {

inline std::uint16_t read_u16_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(p[0]) |
           (static_cast<std::uint16_t>(p[1]) << 8);
}

inline std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline bool checked_range(std::size_t offset,
                          std::size_t len,
                          std::size_t total) noexcept {
    return offset <= total && len <= total - offset;
}

constexpr std::uint32_t kEocdSig = 0x06054b50u;
constexpr std::uint32_t kCdSig = 0x02014b50u;
constexpr std::uint32_t kLfhSig = 0x04034b50u;
constexpr std::size_t kEocdMinSize = 22;
constexpr std::size_t kMaxCommentLen = 65535;
constexpr std::size_t kCdHeaderSize = 46;
constexpr std::size_t kLfhHeaderSize = 30;

}  // namespace

MappedApk::~MappedApk() noexcept {
    close();
}

MappedApk::MappedApk(MappedApk&& other) noexcept
    : fd_(other.fd_), data_(other.data_), size_(other.size_) {
    other.fd_ = -1;
    other.data_ = nullptr;
    other.size_ = 0;
}

MappedApk& MappedApk::operator=(MappedApk&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        data_ = other.data_;
        size_ = other.size_;
        other.fd_ = -1;
        other.data_ = nullptr;
        other.size_ = 0;
    }
    return *this;
}

bool MappedApk::open(const char* path) noexcept {
    close();
    if (path == nullptr || path[0] == '\0') {
        return false;
    }
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || st.st_size <= 0) {
        ::close(fd);
        return false;
    }
    const std::size_t file_size = static_cast<std::size_t>(st.st_size);
    void* mapped = ::mmap(nullptr, file_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED) {
        ::close(fd);
        return false;
    }
    fd_ = fd;
    data_ = static_cast<const std::uint8_t*>(mapped);
    size_ = file_size;
    return true;
}

void MappedApk::close() noexcept {
    if (data_ != nullptr && size_ > 0) {
        ::munmap(const_cast<std::uint8_t*>(data_), size_);
    }
    if (fd_ >= 0) {
        ::close(fd_);
    }
    fd_ = -1;
    data_ = nullptr;
    size_ = 0;
}

bool MappedApk::find_stored_entry(std::string_view entry_path,
                                  const std::uint8_t*& out_ptr,
                                  std::size_t& out_size) const noexcept {
    out_ptr = nullptr;
    out_size = 0;
    if (data_ == nullptr || size_ < kEocdMinSize || entry_path.empty()) {
        return false;
    }
    const std::size_t target_len = entry_path.size();
    if (target_len == 0) {
        return false;
    }

    const std::size_t min_eocd_pos =
        size_ > kEocdMinSize + kMaxCommentLen
            ? size_ - (kEocdMinSize + kMaxCommentLen)
            : 0;
    std::size_t eocd_pos = size_;
    for (std::size_t pos = size_ - kEocdMinSize;; --pos) {
        if (read_u32_le(data_ + pos) == kEocdSig) {
            const std::uint16_t comment_len = read_u16_le(data_ + pos + 20);
            if (pos + kEocdMinSize + comment_len == size_) {
                eocd_pos = pos;
                break;
            }
        }
        if (pos == min_eocd_pos) {
            break;
        }
    }
    if (eocd_pos == size_) {
        return false;
    }

    const std::uint16_t entry_count = read_u16_le(data_ + eocd_pos + 10);
    const std::uint32_t cd_size = read_u32_le(data_ + eocd_pos + 12);
    const std::uint32_t cd_offset = read_u32_le(data_ + eocd_pos + 16);
    if (!checked_range(cd_offset, cd_size, eocd_pos)) {
        return false;
    }

    std::size_t cursor = cd_offset;
    const std::size_t cd_end = static_cast<std::size_t>(cd_offset) + cd_size;
    for (std::uint16_t i = 0; i < entry_count; ++i) {
        if (!checked_range(cursor, kCdHeaderSize, cd_end) ||
            read_u32_le(data_ + cursor) != kCdSig) {
            return false;
        }
        const std::uint16_t method = read_u16_le(data_ + cursor + 10);
        const std::uint32_t comp_size = read_u32_le(data_ + cursor + 20);
        const std::uint32_t uncomp_size = read_u32_le(data_ + cursor + 24);
        const std::uint16_t name_len = read_u16_le(data_ + cursor + 28);
        const std::uint16_t extra_len = read_u16_le(data_ + cursor + 30);
        const std::uint16_t comment_len = read_u16_le(data_ + cursor + 32);
        const std::uint32_t local_off = read_u32_le(data_ + cursor + 42);

        const std::size_t record_extra =
            static_cast<std::size_t>(name_len) + extra_len + comment_len;
        if (!checked_range(cursor + kCdHeaderSize, record_extra, cd_end)) {
            return false;
        }
        if (name_len == target_len &&
            std::memcmp(data_ + cursor + kCdHeaderSize, entry_path.data(),
                        target_len) == 0) {
            if (method != 0 || comp_size != uncomp_size) {
                return false;
            }
            if (!checked_range(local_off, kLfhHeaderSize, size_) ||
                read_u32_le(data_ + local_off) != kLfhSig) {
                return false;
            }
            const std::uint16_t lfh_name_len =
                read_u16_le(data_ + local_off + 26);
            const std::uint16_t lfh_extra_len =
                read_u16_le(data_ + local_off + 28);
            const std::size_t header_total =
                kLfhHeaderSize + lfh_name_len + lfh_extra_len;
            if (!checked_range(local_off, header_total, size_)) {
                return false;
            }
            const std::size_t data_off =
                static_cast<std::size_t>(local_off) + header_total;
            if (!checked_range(data_off, uncomp_size, size_)) {
                return false;
            }
            out_ptr = data_ + data_off;
            out_size = uncomp_size;
            return true;
        }
        cursor += kCdHeaderSize + record_extra;
    }
    return false;
}

}  // namespace shield::container
