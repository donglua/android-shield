#pragma once

#ifndef SHIELD_DEBUG_LOGS
#define SHIELD_DEBUG_LOGS 0
#endif

#if SHIELD_DEBUG_LOGS && defined(__ANDROID__)
#include <android/log.h>
#define SHIELD_LOG_TAG "ShieldNative"
#define SHIELD_LOGD(...) \
    ((void)__android_log_print(ANDROID_LOG_DEBUG, SHIELD_LOG_TAG, __VA_ARGS__))
#define SHIELD_LOGI(...) \
    ((void)__android_log_print(ANDROID_LOG_INFO, SHIELD_LOG_TAG, __VA_ARGS__))
#define SHIELD_LOGW(...) \
    ((void)__android_log_print(ANDROID_LOG_WARN, SHIELD_LOG_TAG, __VA_ARGS__))
#define SHIELD_LOGE(...) \
    ((void)__android_log_print(ANDROID_LOG_ERROR, SHIELD_LOG_TAG, __VA_ARGS__))
#elif SHIELD_DEBUG_LOGS
#include <cstdio>
#define SHIELD_LOG_TAG "ShieldNative"
#define SHIELD_LOGD(fmt, ...) \
    ((void)std::fprintf(stderr, "[D/" SHIELD_LOG_TAG "] " fmt "\n", ##__VA_ARGS__))
#define SHIELD_LOGI(fmt, ...) \
    ((void)std::fprintf(stderr, "[I/" SHIELD_LOG_TAG "] " fmt "\n", ##__VA_ARGS__))
#define SHIELD_LOGW(fmt, ...) \
    ((void)std::fprintf(stderr, "[W/" SHIELD_LOG_TAG "] " fmt "\n", ##__VA_ARGS__))
#define SHIELD_LOGE(fmt, ...) \
    ((void)std::fprintf(stderr, "[E/" SHIELD_LOG_TAG "] " fmt "\n", ##__VA_ARGS__))
#else
#define SHIELD_LOGD(...) ((void)0)
#define SHIELD_LOGI(...) ((void)0)
#define SHIELD_LOGW(...) ((void)0)
#define SHIELD_LOGE(...) ((void)0)
#endif
