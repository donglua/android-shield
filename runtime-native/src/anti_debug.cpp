#include <shield/anti_debug.hpp>

#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <pthread.h>

#include <shield/runtime_state.hpp>

namespace shield::rasp {
namespace {

constexpr std::string_view kHookSignatures[] = {
    "frida-agent",
    "frida-gadget",
    "liblsposed",
    "libxposed_art",
    "substrate",
};

constexpr std::size_t max_hook_signature_len() noexcept {
    std::size_t max_len = 0;
    for (const auto sig : kHookSignatures) {
        if (sig.size() > max_len) {
            max_len = sig.size();
        }
    }
    return max_len;
}

char ascii_lower(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool contains_ci(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.empty() || haystack.size() < needle.size()) {
        return false;
    }
    const std::size_t limit = haystack.size() - needle.size();
    for (std::size_t i = 0; i <= limit; ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (ascii_lower(haystack[i + j]) != needle[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

#if SHIELD_ANTI_DEBUG
void on_tamper_detected() noexcept {
    runtime::poison_runtime_state();
    std::abort();
}

std::atomic<bool> g_watchdog_running{false};
std::atomic<bool> g_watchdog_stop{false};
pthread_mutex_t g_watchdog_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_watchdog_cond = PTHREAD_COND_INITIALIZER;
pthread_t g_watchdog_thread{};

void* watchdog_entry(void*) noexcept {
    constexpr long kCheckIntervalSec = 5;
    while (!g_watchdog_stop.load(std::memory_order_acquire)) {
        if (check_proc_self_status() || check_proc_self_maps()) {
            on_tamper_detected();
        }
        pthread_mutex_lock(&g_watchdog_mutex);
        if (!g_watchdog_stop.load(std::memory_order_acquire)) {
            struct timespec ts{};
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += kCheckIntervalSec;
            pthread_cond_timedwait(&g_watchdog_cond, &g_watchdog_mutex, &ts);
        }
        pthread_mutex_unlock(&g_watchdog_mutex);
    }
    return nullptr;
}

void atexit_stop_watchdog() noexcept {
    stop_anti_debug_watchdog();
}
#endif

}  // namespace

bool parse_tracer_pid(std::string_view status_text, int* out_pid) noexcept {
    if (out_pid != nullptr) {
        *out_pid = 0;
    }
    constexpr std::string_view kPrefix = "TracerPid:";
    std::size_t pos = 0;
    while (pos < status_text.size()) {
        std::size_t end = status_text.find('\n', pos);
        if (end == std::string_view::npos) {
            end = status_text.size();
        }
        std::string_view line = status_text.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        if (line.size() >= kPrefix.size() &&
            line.substr(0, kPrefix.size()) == kPrefix) {
            std::string_view rest = line.substr(kPrefix.size());
            std::size_t i = 0;
            while (i < rest.size() && (rest[i] == ' ' || rest[i] == '\t')) {
                ++i;
            }
            if (i < rest.size()) {
                bool neg = false;
                if (rest[i] == '-') {
                    neg = true;
                    ++i;
                }
                int pid = 0;
                bool any_digit = false;
                bool overflow = false;
                constexpr int kMaxInt = std::numeric_limits<int>::max();
                while (i < rest.size() &&
                       std::isdigit(static_cast<unsigned char>(rest[i]))) {
                    any_digit = true;
                    const int digit = rest[i] - '0';
                    if (overflow || pid > (kMaxInt - digit) / 10) {
                        overflow = true;
                    } else {
                        pid = pid * 10 + digit;
                    }
                    ++i;
                }
                if (any_digit) {
                    if (overflow) {
                        pid = neg ? std::numeric_limits<int>::min() : kMaxInt;
                    } else if (neg) {
                        pid = -pid;
                    }
                    if (out_pid != nullptr) {
                        *out_pid = pid;
                    }
                    return overflow || pid != 0;
                }
            }
            return false;
        }
        pos = end + 1;
    }
    return false;
}

bool scan_maps_for_hooks(std::string_view maps_text) noexcept {
    for (const auto sig : kHookSignatures) {
        if (contains_ci(maps_text, sig)) {
            return true;
        }
    }
    return false;
}

bool check_proc_self_status() noexcept {
    std::FILE* f = std::fopen("/proc/self/status", "r");
    if (f == nullptr) {
        return false;
    }
    char line[512];
    bool traced = false;
    while (std::fgets(line, sizeof(line), f) != nullptr) {
        if (std::strncmp(line, "TracerPid:", 10) == 0) {
            traced = parse_tracer_pid(line);
            break;
        }
    }
    std::fclose(f);
    return traced;
}

bool check_proc_self_maps() noexcept {
    std::FILE* f = std::fopen("/proc/self/maps", "r");
    if (f == nullptr) {
        return false;
    }
    constexpr std::size_t kMaxSig = max_hook_signature_len();
    constexpr std::size_t kOverlap = kMaxSig > 0 ? kMaxSig - 1 : 0;
    char buf[kOverlap + 1024];
    std::size_t prefix = 0;
    bool hooked = false;
    while (std::fgets(buf + prefix, static_cast<int>(sizeof(buf) - prefix), f) !=
           nullptr) {
        const std::size_t chunk_len = std::strlen(buf + prefix);
        const std::size_t total_len = prefix + chunk_len;
        if (scan_maps_for_hooks(std::string_view(buf, total_len))) {
            hooked = true;
            break;
        }
        if (chunk_len > 0 && buf[total_len - 1] != '\n') {
            const std::size_t keep = total_len < kOverlap ? total_len : kOverlap;
            std::memmove(buf, buf + total_len - keep, keep);
            prefix = keep;
        } else {
            prefix = 0;
        }
    }
    std::fclose(f);
    return hooked;
}

bool check_java_debugger_connected(JNIEnv* env) noexcept {
#if SHIELD_ANTI_DEBUG
    if (env == nullptr) {
        return false;
    }
    jclass debug_cls = env->FindClass("android/os/Debug");
    if (debug_cls == nullptr) {
        if (env->ExceptionCheck() == JNI_TRUE) {
            env->ExceptionClear();
        }
        return false;
    }
    jmethodID mid =
        env->GetStaticMethodID(debug_cls, "isDebuggerConnected", "()Z");
    if (mid == nullptr) {
        if (env->ExceptionCheck() == JNI_TRUE) {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(debug_cls);
        return false;
    }
    const jboolean connected = env->CallStaticBooleanMethodA(debug_cls, mid, nullptr);
    if (env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
        env->DeleteLocalRef(debug_cls);
        return false;
    }
    env->DeleteLocalRef(debug_cls);
    return connected == JNI_TRUE;
#else
    (void)env;
    return false;
#endif
}

bool anti_debug_check_now(JNIEnv* env) noexcept {
#if SHIELD_ANTI_DEBUG
    return check_proc_self_status() || check_proc_self_maps() ||
           check_java_debugger_connected(env);
#else
    (void)env;
    return false;
#endif
}

void anti_debug_initial_check(JNIEnv* env) noexcept {
#if SHIELD_ANTI_DEBUG
    if (anti_debug_check_now(env)) {
        on_tamper_detected();
    }
#else
    (void)env;
#endif
}

void start_anti_debug_watchdog() noexcept {
#if SHIELD_ANTI_DEBUG
    bool expected = false;
    if (!g_watchdog_running.compare_exchange_strong(
            expected, true, std::memory_order_acq_rel)) {
        return;
    }
    g_watchdog_stop.store(false, std::memory_order_release);
    if (pthread_create(&g_watchdog_thread, nullptr, &watchdog_entry, nullptr) !=
        0) {
        g_watchdog_running.store(false, std::memory_order_release);
        return;
    }
    std::atexit(&atexit_stop_watchdog);
#endif
}

void stop_anti_debug_watchdog() noexcept {
#if SHIELD_ANTI_DEBUG
    if (!g_watchdog_running.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    pthread_mutex_lock(&g_watchdog_mutex);
    g_watchdog_stop.store(true, std::memory_order_release);
    pthread_cond_broadcast(&g_watchdog_cond);
    pthread_mutex_unlock(&g_watchdog_mutex);
    pthread_join(g_watchdog_thread, nullptr);
#endif
}

}  // namespace shield::rasp
