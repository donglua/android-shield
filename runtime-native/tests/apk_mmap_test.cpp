#include <shield/apk_mmap.hpp>

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <unistd.h>

namespace {

void push_u16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
}

void push_u32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
}

std::vector<std::uint8_t> make_zip_with_entry(const std::string& name,
                                              const std::vector<std::uint8_t>& payload,
                                              std::uint16_t method,
                                              std::uint16_t local_extra_len) {
    std::vector<std::uint8_t> zip;
    const std::uint32_t lfh_offset = 0;
    // Local file header (30 bytes + name + extra)
    push_u32(zip, 0x04034b50u);
    push_u16(zip, 20);
    push_u16(zip, 0);
    push_u16(zip, method);
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u32(zip, 0);
    push_u32(zip, static_cast<std::uint32_t>(payload.size()));
    push_u32(zip, static_cast<std::uint32_t>(payload.size()));
    push_u16(zip, static_cast<std::uint16_t>(name.size()));
    push_u16(zip, local_extra_len);
    zip.insert(zip.end(), name.begin(), name.end());
    zip.insert(zip.end(), local_extra_len, 0xAA);
    zip.insert(zip.end(), payload.begin(), payload.end());

    const std::uint32_t cd_offset = static_cast<std::uint32_t>(zip.size());
    push_u32(zip, 0x02014b50u);
    push_u16(zip, 20);
    push_u16(zip, 20);
    push_u16(zip, 0);
    push_u16(zip, method);
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u32(zip, 0);
    push_u32(zip, static_cast<std::uint32_t>(payload.size()));
    push_u32(zip, static_cast<std::uint32_t>(payload.size()));
    push_u16(zip, static_cast<std::uint16_t>(name.size()));
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u32(zip, 0);
    push_u32(zip, lfh_offset);
    zip.insert(zip.end(), name.begin(), name.end());
    const std::uint32_t cd_size =
        static_cast<std::uint32_t>(zip.size()) - cd_offset;

    // EOCD
    push_u32(zip, 0x06054b50u);
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u16(zip, 1);
    push_u16(zip, 1);
    push_u32(zip, cd_size);
    push_u32(zip, cd_offset);
    push_u16(zip, 0);
    return zip;
}

std::string write_temp_file(const std::vector<std::uint8_t>& bytes) {
    char tmpl[] = "/tmp/shield_apk_mmap_XXXXXX";
    const int fd = ::mkstemp(tmpl);
    assert(fd >= 0);
    std::size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + written,
                                  bytes.size() - written);
        assert(n > 0);
        written += static_cast<std::size_t>(n);
    }
    ::close(fd);
    return std::string(tmpl);
}

void test_finds_stored_entry_with_extra_padding() {
    const std::vector<std::uint8_t> payload = {1, 2, 3, 4, 5, 6, 7, 8};
    const auto zip = make_zip_with_entry("assets/shield.dat", payload, 0, 12);
    const std::string path = write_temp_file(zip);

    shield::container::MappedApk apk;
    assert(apk.open(path.c_str()));
    const std::uint8_t* ptr = nullptr;
    std::size_t size = 0;
    assert(apk.find_stored_entry("assets/shield.dat", ptr, size));
    assert(size == payload.size());
    assert(std::memcmp(ptr, payload.data(), payload.size()) == 0);

    // Missing entry must fail cleanly.
    assert(!apk.find_stored_entry("assets/other.dat", ptr, size));
    assert(ptr == nullptr && size == 0);

    apk.close();
    assert(!apk.is_open());
    std::remove(path.c_str());
}

void test_rejects_deflated_entry() {
    const std::vector<std::uint8_t> payload = {9, 8, 7, 6};
    const auto zip = make_zip_with_entry("assets/shield.dat", payload, 8, 0);
    const std::string path = write_temp_file(zip);

    shield::container::MappedApk apk;
    assert(apk.open(path.c_str()));
    const std::uint8_t* ptr = nullptr;
    std::size_t size = 0;
    assert(!apk.find_stored_entry("assets/shield.dat", ptr, size));
    apk.close();
    std::remove(path.c_str());
}

void test_rejects_truncated_and_empty_files() {
    const std::vector<std::uint8_t> garbage = {0x50, 0x4b, 0x03, 0x04, 0x00};
    const std::string path = write_temp_file(garbage);

    shield::container::MappedApk apk;
    assert(apk.open(path.c_str()));
    const std::uint8_t* ptr = nullptr;
    std::size_t size = 0;
    assert(!apk.find_stored_entry("assets/shield.dat", ptr, size));
    apk.close();
    std::remove(path.c_str());

    const std::string empty_path = write_temp_file({});
    assert(!apk.open(empty_path.c_str()));
    assert(!apk.is_open());
    std::remove(empty_path.c_str());
}

void test_classify_apk_payload_load_fail_closed() {
    using shield::Status;
    using shield::container::ApkLoadOutcome;
    using shield::container::classify_apk_payload_load;

    assert(classify_apk_payload_load(false, Status::kOk) ==
           ApkLoadOutcome::kUnavailable);
    assert(classify_apk_payload_load(true, Status::kOk) ==
           ApkLoadOutcome::kLoaded);
    assert(classify_apk_payload_load(true, Status::kAuthFailed) ==
           ApkLoadOutcome::kIntegrityFailure);
    assert(classify_apk_payload_load(true, Status::kInvalidMagic) ==
           ApkLoadOutcome::kIntegrityFailure);
    assert(classify_apk_payload_load(true, Status::kTruncatedInput) ==
           ApkLoadOutcome::kIntegrityFailure);
}

void test_find_base_apk_from_maps_text() {
    using shield::container::find_base_apk_from_maps_text;

    std::string out;
    const char* sample =
        "70000000-70010000 r--p 00000000 103:00 123 /data/app/pkg/base.apk (deleted)\n"
        "70020000-70030000 r--p 00000000 103:00 124 /data/app/pkg/split_config.arm64_v8a.apk\n"
        "70040000-70050000 r--p 00000000 103:00 125 relative/base.apk\n"
        "70060000-70070000 r--p 00000000 103:00 126 /data/app/~~abc/pkg/base.apk\n";
    assert(find_base_apk_from_maps_text(sample, out));
    assert(out == "/data/app/~~abc/pkg/base.apk");

    // Falls back to non-deleted split APK when no base.apk mapping exists.
    const char* split_only =
        "70020000-70030000 r--p 00000000 103:00 124 /data/app/pkg/split_config.arm64_v8a.apk\n";
    assert(find_base_apk_from_maps_text(split_only, out));
    assert(out == "/data/app/pkg/split_config.arm64_v8a.apk");

    // Rejects deleted / non-apk / empty maps.
    const char* none =
        "70000000-70010000 r--p 00000000 103:00 123 /system/lib64/libc.so\n"
        "70010000-70020000 r--p 00000000 103:00 124 /data/app/pkg/base.apk (deleted)\n";
    assert(!find_base_apk_from_maps_text(none, out));
    assert(out.empty());
}

}  // namespace

int main() {
    test_finds_stored_entry_with_extra_padding();
    test_rejects_deflated_entry();
    test_rejects_truncated_and_empty_files();
    test_classify_apk_payload_load_fail_closed();
    test_find_base_apk_from_maps_text();
    return 0;
}
