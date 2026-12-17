cmake_minimum_required(VERSION 3.22)

# Select an OLLVM-compatible Clang before project() enables the compiler.
set(SHIELD_CLANG_BIN "" CACHE FILEPATH "Optional Clang/OLLVM Clang executable")
if(SHIELD_CLANG_BIN)
    set(CMAKE_CXX_COMPILER "${SHIELD_CLANG_BIN}" CACHE FILEPATH "C++ compiler" FORCE)
endif()

project(shield_runtime VERSION 0.1.0 LANGUAGES CXX)

set(SHIELD_OLLVM_FLAGS "" CACHE STRING "Additional flags for an OLLVM-compatible Clang")
option(SHIELD_DEBUG_LOGS "Enable debug logcat output in runtime-native" OFF)
option(SHIELD_ANTI_DEBUG "Enable RASP anti-debug and anti-hook checks" ON)
option(SHIELD_PROFILE_HOT "Enable opt-in VMP hot method Top-20 profiling" OFF)
set(SHIELD_PRIVATE_PEPPER_HEX "" CACHE STRING "Optional 64-hex-char private pepper digest")
set(SHIELD_PRIVATE_PEPPER_FP_BYTES "" CACHE STRING "Optional 8 comma-separated hex bytes for pepper fingerprint marker")

add_library(shield_build_flags INTERFACE)
target_compile_features(shield_build_flags INTERFACE cxx_std_17)
target_compile_definitions(shield_build_flags INTERFACE
    SHIELD_DEBUG_LOGS=$<BOOL:${SHIELD_DEBUG_LOGS}>
    SHIELD_ANTI_DEBUG=$<BOOL:${SHIELD_ANTI_DEBUG}>
    SHIELD_PROFILE_HOT=$<BOOL:${SHIELD_PROFILE_HOT}>
)
if(SHIELD_PRIVATE_PEPPER_HEX)
    target_compile_definitions(shield_build_flags INTERFACE
        SHIELD_PRIVATE_PEPPER_HEX="${SHIELD_PRIVATE_PEPPER_HEX}"
    )
endif()
if(SHIELD_PRIVATE_PEPPER_FP_BYTES)
    target_compile_definitions(shield_build_flags INTERFACE
        SHIELD_PRIVATE_PEPPER_FP_BYTES=${SHIELD_PRIVATE_PEPPER_FP_BYTES}
    )
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(shield_build_flags INTERFACE
        -fno-rtti
        -fno-exceptions
        -fvisibility=hidden
        -ffunction-sections
        -fdata-sections
        -Wall
        -Wextra
    )
endif()

if(SHIELD_OLLVM_FLAGS)
    separate_arguments(SHIELD_OLLVM_FLAGS_LIST NATIVE_COMMAND "${SHIELD_OLLVM_FLAGS}")
    target_compile_options(shield_build_flags INTERFACE ${SHIELD_OLLVM_FLAGS_LIST})
endif()

add_library(shield_runtime STATIC
    src/crypto/chacha20_poly1305.cpp
    src/crypto/sha256.cpp
    src/container/apk_mmap.cpp
    src/container/shld_container.cpp
    src/inflate.cpp
    src/lz4.cpp
    src/anti_debug.cpp
    src/hot_profiler.cpp
    src/root_key.cpp
    src/frame_arena.cpp
    src/resolution_cache.cpp
    src/runtime_state.cpp
    src/vmp_interpreter.cpp
    src/vmp_verifier.cpp
)
target_include_directories(shield_runtime PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
if(NOT ANDROID)
    find_package(Threads REQUIRED)
    target_include_directories(shield_runtime PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/tests/mock_jni>
    )
    target_link_libraries(shield_runtime PUBLIC Threads::Threads)
endif()
target_link_libraries(shield_runtime PUBLIC shield_build_flags)
set_target_properties(shield_runtime PROPERTIES POSITION_INDEPENDENT_CODE ON)

if(ANDROID)
    add_library(shield SHARED src/jni_onload.cpp)
    target_link_libraries(shield PRIVATE shield_runtime)
    if(SHIELD_DEBUG_LOGS OR SHIELD_PROFILE_HOT)
        target_link_libraries(shield PRIVATE log)
    endif()
    target_link_options(shield PRIVATE
        -Wl,--gc-sections
        "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map"
    )
    set_target_properties(shield PROPERTIES LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/exports.map")

    if(ANDROID_ABI MATCHES "^(arm64-v8a|x86_64)$")
        target_link_options(shield PRIVATE -Wl,-z,max-page-size=16384)
    endif()
else()
    include(CTest)
    if(BUILD_TESTING)
        add_executable(shield_protocol_golden_test
            tests/generated_protocol_golden.cpp
        )
        target_link_libraries(shield_protocol_golden_test PRIVATE shield_runtime)
        target_compile_definitions(shield_protocol_golden_test PRIVATE
            SHLD_PROTOCOL_GOLDEN_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../protocol/golden/isa_v1.txt"
        )
        add_test(NAME shield_protocol_golden_test COMMAND shield_protocol_golden_test)

        add_executable(shield_apk_mmap_test
            tests/apk_mmap_test.cpp
        )
        target_link_libraries(shield_apk_mmap_test PRIVATE shield_runtime)
        add_test(NAME shield_apk_mmap_test COMMAND shield_apk_mmap_test)

        add_executable(shield_crypto_container_test
            tests/crypto_container_test.cpp
        )
        target_link_libraries(shield_crypto_container_test PRIVATE shield_runtime)
        add_test(NAME shield_crypto_container_test COMMAND shield_crypto_container_test)

        add_executable(shield_vmp_interpreter_test
            tests/vmp_interpreter_test.cpp
        )
        target_link_libraries(shield_vmp_interpreter_test PRIVATE shield_runtime)
        add_test(NAME shield_vmp_interpreter_test COMMAND shield_vmp_interpreter_test)

        # Manual benchmark, not a CTest test (see file header).
        add_executable(shield_resolution_bench
            tests/resolution_bench.cpp
        )
        target_link_libraries(shield_resolution_bench PRIVATE shield_runtime)

        add_executable(shield_resolution_cache_test
            tests/resolution_cache_test.cpp
        )
        target_link_libraries(shield_resolution_cache_test PRIVATE shield_runtime)
        add_test(NAME shield_resolution_cache_test COMMAND shield_resolution_cache_test)

        add_executable(shield_root_key_test
            tests/root_key_test.cpp
        )
        target_link_libraries(shield_root_key_test PRIVATE shield_runtime)
        add_test(NAME shield_root_key_test COMMAND shield_root_key_test)

        add_executable(shield_anti_debug_test
            tests/anti_debug_test.cpp
        )
        target_link_libraries(shield_anti_debug_test PRIVATE shield_runtime)
        add_test(NAME shield_anti_debug_test COMMAND shield_anti_debug_test)

        add_executable(shield_mock_jni_test
            tests/mock_jni_test.cpp
            src/jni_onload.cpp
        )
        target_link_libraries(shield_mock_jni_test PRIVATE shield_runtime)
        add_test(NAME shield_mock_jni_test COMMAND shield_mock_jni_test)

        add_executable(shield_cross_lang_golden_test
            tests/cross_lang_golden_test.cpp
        )
        target_link_libraries(shield_cross_lang_golden_test PRIVATE shield_runtime)
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../protocol/golden/m1_1_arithmetic_loop.shld")
            add_test(
                NAME shield_cross_lang_golden_test
                COMMAND shield_cross_lang_golden_test
                    "${CMAKE_CURRENT_SOURCE_DIR}/../protocol/golden/m1_1_arithmetic_loop.shld"
                    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            )
        endif()
    endif()
endif()
