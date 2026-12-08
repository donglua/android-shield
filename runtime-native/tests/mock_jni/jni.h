#pragma once

#include <cstddef>
#include <cstdint>

#if defined(__ANDROID__)
#error "mock_jni/jni.h must never be included on Android builds"
#endif

#ifndef JNIEXPORT
#define JNIEXPORT
#endif

#ifndef JNICALL
#define JNICALL
#endif

using jboolean = std::uint8_t;
using jbyte = std::int8_t;
using jchar = std::uint16_t;
using jshort = std::int16_t;
using jint = std::int32_t;
using jlong = std::int64_t;
using jfloat = float;
using jdouble = double;
using jsize = jint;

struct _jobject {};
struct _jclass : _jobject {};
struct _jstring : _jobject {};
struct _jarray : _jobject {};
struct _jobjectArray : _jarray {};
struct _jbyteArray : _jarray {};
struct _jthrowable : _jobject {};

using jobject = _jobject*;
using jclass = _jclass*;
using jstring = _jstring*;
using jarray = _jarray*;
using jobjectArray = _jobjectArray*;
using jbyteArray = _jbyteArray*;
using jthrowable = _jthrowable*;
using jweak = jobject;

struct _jfieldID;
struct _jmethodID;
using jfieldID = _jfieldID*;
using jmethodID = _jmethodID*;

union jvalue {
    jboolean z;
    jbyte b;
    jchar c;
    jshort s;
    jint i;
    jlong j;
    jfloat f;
    jdouble d;
    jobject l;
};

struct JNINativeMethod {
    const char* name;
    const char* signature;
    void* fnPtr;
};

inline constexpr jboolean JNI_FALSE = 0;
inline constexpr jboolean JNI_TRUE = 1;

inline constexpr jint JNI_OK = 0;
inline constexpr jint JNI_ERR = -1;
inline constexpr jint JNI_EDETACHED = -2;
inline constexpr jint JNI_EVERSION = -3;

inline constexpr jint JNI_VERSION_1_6 = 0x00010006;

struct _JNIEnv;
struct _JavaVM;
using JNIEnv = _JNIEnv;
using JavaVM = _JavaVM;

struct JNINativeInterface_ {
    jclass (*FindClass)(JNIEnv* env, const char* name);
    jclass (*GetSuperclass)(JNIEnv* env, jclass clazz);
    jint (*ThrowNew)(JNIEnv* env, jclass clazz, const char* message);
    jthrowable (*ExceptionOccurred)(JNIEnv* env);
    jboolean (*ExceptionCheck)(JNIEnv* env);
    void (*ExceptionClear)(JNIEnv* env);
    jobject (*NewGlobalRef)(JNIEnv* env, jobject obj);
    void (*DeleteGlobalRef)(JNIEnv* env, jobject globalRef);
    jobject (*NewLocalRef)(JNIEnv* env, jobject ref);
    void (*DeleteLocalRef)(JNIEnv* env, jobject localRef);
    jboolean (*IsSameObject)(JNIEnv* env, jobject ref1, jobject ref2);
    jmethodID (*GetMethodID)(JNIEnv* env, jclass clazz, const char* name, const char* sig);
    jint (*CallIntMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jsize (*GetArrayLength)(JNIEnv* env, jarray array);
    jobject (*GetObjectArrayElement)(JNIEnv* env, jobjectArray array, jsize index);
    jint (*RegisterNatives)(JNIEnv* env, jclass clazz, const JNINativeMethod* methods, jint nMethods);
};

struct _JNIEnv {
    const JNINativeInterface_* functions;

    jclass FindClass(const char* name) {
        return functions->FindClass(this, name);
    }
    jclass GetSuperclass(jclass clazz) {
        return functions->GetSuperclass(this, clazz);
    }
    jint ThrowNew(jclass clazz, const char* message) {
        return functions->ThrowNew(this, clazz, message);
    }
    jthrowable ExceptionOccurred() {
        return functions->ExceptionOccurred(this);
    }
    jboolean ExceptionCheck() {
        return functions->ExceptionCheck(this);
    }
    void ExceptionClear() {
        functions->ExceptionClear(this);
    }
    jobject NewGlobalRef(jobject obj) {
        return functions->NewGlobalRef(this, obj);
    }
    void DeleteGlobalRef(jobject globalRef) {
        functions->DeleteGlobalRef(this, globalRef);
    }
    jobject NewLocalRef(jobject ref) {
        return functions->NewLocalRef(this, ref);
    }
    void DeleteLocalRef(jobject localRef) {
        functions->DeleteLocalRef(this, localRef);
    }
    jboolean IsSameObject(jobject ref1, jobject ref2) {
        return functions->IsSameObject(this, ref1, ref2);
    }
    jmethodID GetMethodID(jclass clazz, const char* name, const char* sig) {
        return functions->GetMethodID(this, clazz, name, sig);
    }
    jint CallIntMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallIntMethodA(this, obj, methodID, args);
    }
    jsize GetArrayLength(jarray array) {
        return functions->GetArrayLength(this, array);
    }
    jobject GetObjectArrayElement(jobjectArray array, jsize index) {
        return functions->GetObjectArrayElement(this, array, index);
    }
    jint RegisterNatives(jclass clazz, const JNINativeMethod* methods, jint nMethods) {
        return functions->RegisterNatives(this, clazz, methods, nMethods);
    }
};

struct JNIInvokeInterface_ {
    jint (*GetEnv)(JavaVM* vm, void** penv, jint version);
};

struct _JavaVM {
    const JNIInvokeInterface_* functions;

    jint GetEnv(void** penv, jint version) {
        return functions->GetEnv(this, penv, version);
    }
};

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved);
