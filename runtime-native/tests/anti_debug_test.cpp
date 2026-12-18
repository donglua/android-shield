#include <shield/anti_debug.hpp>

#include <iostream>
#include <limits>

namespace {

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::cerr << "Check failed at line " << __LINE__ << ": " << #cond << '\n'; \
            return 1;                                                                  \
        }                                                                              \
    } while (0)

}  // namespace

int main() {
    // /proc/self/status TracerPid parsing.
    int pid = -1;
    CHECK(!shield::rasp::parse_tracer_pid("Name:\tapp\nTracerPid:\t0\nUid:\t1000\n", &pid));
    CHECK(pid == 0);

    CHECK(shield::rasp::parse_tracer_pid("Name:\tapp\nTracerPid:\t1234\nUid:\t1000\n", &pid));
    CHECK(pid == 1234);

    CHECK(!shield::rasp::parse_tracer_pid("Name:\tapp\nPid:\t999\n", &pid));
    CHECK(pid == 0);

    CHECK(shield::rasp::parse_tracer_pid("TracerPid:\t999999999999999999999\n", &pid));
    CHECK(pid == std::numeric_limits<int>::max());

    CHECK(shield::rasp::parse_tracer_pid("TracerPid:\t-999999999999999999999\n", &pid));
    CHECK(pid == std::numeric_limits<int>::min());

    CHECK(shield::rasp::parse_tracer_pid("TracerPid:\t-42\r\n", &pid));
    CHECK(pid == -42);

    // /proc/self/maps hook scanning.
    const char* clean_maps =
        "7f80000000-7f80010000 r-xp 00000000 fc:00 1234 /data/app/com.example/lib/arm64/libshield.so\n"
        "7f80010000-7f80020000 r--p 00010000 fc:00 5678 /system/lib64/libc.so\n";
    CHECK(!shield::rasp::scan_maps_for_hooks(clean_maps));

    CHECK(shield::rasp::scan_maps_for_hooks(
        "7f90000000-7f90500000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n"));
    CHECK(shield::rasp::scan_maps_for_hooks(
        "7f90000000-7f90500000 r-xp 00000000 00:00 0 /data/local/tmp/Frida-Gadget.so\n"));
    CHECK(shield::rasp::scan_maps_for_hooks(
        "7f90000000-7f90500000 r-xp 00000000 00:00 0 /data/adb/modules/zygisk_lsposed/liblsposed.so\n"));
    CHECK(shield::rasp::scan_maps_for_hooks(
        "7f90000000-7f90500000 r-xp 00000000 00:00 0 /system/lib64/libxposed_art.so\n"));
    CHECK(shield::rasp::scan_maps_for_hooks(
        "7f90000000-7f90500000 r-xp 00000000 00:00 0 /usr/lib/libsubstrate.so\n"));

    // Live host environment check + watchdog start/stop.
    CHECK(!shield::rasp::anti_debug_check_now(nullptr));
    shield::rasp::anti_debug_initial_check(nullptr);
    shield::rasp::start_anti_debug_watchdog();
    shield::rasp::stop_anti_debug_watchdog();

    std::cout << "anti_debug_test passed\n";
    return 0;
}
