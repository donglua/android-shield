#pragma once

#include <jni.h>

#include <string_view>

#ifndef SHIELD_ANTI_DEBUG
#define SHIELD_ANTI_DEBUG 1
#endif

namespace shield::rasp {

// Pure parsing helpers exposed for unit testing.
// Returns true if TracerPid is present and non-zero.
bool parse_tracer_pid(std::string_view status_text,
                      int* out_pid = nullptr) noexcept;

// Returns true if any line in /proc/self/maps contains a known
// instrumentation/hooking library (frida-agent, frida-gadget,
// liblsposed, libxposed_art, substrate).
bool scan_maps_for_hooks(std::string_view maps_text) noexcept;

// Live /proc/self/* and JNI checks.
bool check_proc_self_status() noexcept;
bool check_proc_self_maps() noexcept;
bool check_java_debugger_connected(JNIEnv* env) noexcept;

// Runs all enabled anti-debug/anti-hook checks without aborting.
bool anti_debug_check_now(JNIEnv* env = nullptr) noexcept;

// Runs initial checks (JNI + /proc/self/*) and wipes/aborts on detection.
void anti_debug_initial_check(JNIEnv* env) noexcept;

// Starts/stops the low-frequency pure-C++ background watchdog thread
// (zero JNI calls inside the thread). Safe to call multiple times.
void start_anti_debug_watchdog() noexcept;
void stop_anti_debug_watchdog() noexcept;

}  // namespace shield::rasp
