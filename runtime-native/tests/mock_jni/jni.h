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
struct _jbooleanArray : _jarray {};
struct _jcharArray : _jarray {};
struct _jshortArray : _jarray {};
struct _jintArray : _jarray {};
struct _jlongArray : _jarray {};
struct _jfloatArray : _jarray {};
struct _jdoubleArray : _jarray {};
using jbooleanArray = _jbooleanArray*;
using jcharArray = _jcharArray*;
using jshortArray = _jshortArray*;
using jintArray = _jintArray*;
using jlongArray = _jlongArray*;
using jfloatArray = _jfloatArray*;
using jdoubleArray = _jdoubleArray*;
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
    jint (*Throw)(JNIEnv* env, jthrowable obj);
    jboolean (*IsInstanceOf)(JNIEnv* env, jobject obj, jclass clazz);
    jclass (*GetObjectClass)(JNIEnv* env, jobject obj);
    jobject (*AllocObject)(JNIEnv* env, jclass clazz);
    jobject (*NewObjectA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jmethodID (*GetStaticMethodID)(JNIEnv* env, jclass clazz, const char* name, const char* sig);
    jfieldID (*GetFieldID)(JNIEnv* env, jclass clazz, const char* name, const char* sig);
    jfieldID (*GetStaticFieldID)(JNIEnv* env, jclass clazz, const char* name, const char* sig);
    jstring (*NewStringUTF)(JNIEnv* env, const char* bytes);
    jobjectArray (*NewObjectArray)(JNIEnv* env, jsize length, jclass elementClass, jobject initialElement);
    void (*SetObjectArrayElement)(JNIEnv* env, jobjectArray array, jsize index, jobject value);
    void* (*GetPrimitiveArrayCritical)(JNIEnv* env, jarray array, jboolean* isCopy);
    void (*ReleasePrimitiveArrayCritical)(JNIEnv* env, jarray array, void* carray, jint mode);
    jint (*MonitorEnter)(JNIEnv* env, jobject obj);
    jint (*MonitorExit)(JNIEnv* env, jobject obj);
    void (*GetByteArrayRegion)(JNIEnv* env, jbyteArray array, jsize start, jsize len, jbyte* buf);
    void (*CallVoidMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    void (*CallStaticVoidMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    void (*CallNonvirtualVoidMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jboolean (*CallBooleanMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jboolean (*CallStaticBooleanMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jboolean (*CallNonvirtualBooleanMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jbyte (*CallByteMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jbyte (*CallStaticByteMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jbyte (*CallNonvirtualByteMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jchar (*CallCharMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jchar (*CallStaticCharMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jchar (*CallNonvirtualCharMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jshort (*CallShortMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jshort (*CallStaticShortMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jshort (*CallNonvirtualShortMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jint (*CallStaticIntMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jint (*CallNonvirtualIntMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jlong (*CallLongMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jlong (*CallStaticLongMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jlong (*CallNonvirtualLongMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jfloat (*CallFloatMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jfloat (*CallStaticFloatMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jfloat (*CallNonvirtualFloatMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jdouble (*CallDoubleMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jdouble (*CallStaticDoubleMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jdouble (*CallNonvirtualDoubleMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jobject (*CallObjectMethodA)(JNIEnv* env, jobject obj, jmethodID methodID, const jvalue* args);
    jobject (*CallStaticObjectMethodA)(JNIEnv* env, jclass clazz, jmethodID methodID, const jvalue* args);
    jobject (*CallNonvirtualObjectMethodA)(JNIEnv* env, jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jboolean (*GetBooleanField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetBooleanField)(JNIEnv* env, jobject obj, jfieldID fieldID, jboolean value);
    jboolean (*GetStaticBooleanField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticBooleanField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jboolean value);
    jbyte (*GetByteField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetByteField)(JNIEnv* env, jobject obj, jfieldID fieldID, jbyte value);
    jbyte (*GetStaticByteField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticByteField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jbyte value);
    jchar (*GetCharField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetCharField)(JNIEnv* env, jobject obj, jfieldID fieldID, jchar value);
    jchar (*GetStaticCharField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticCharField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jchar value);
    jshort (*GetShortField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetShortField)(JNIEnv* env, jobject obj, jfieldID fieldID, jshort value);
    jshort (*GetStaticShortField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticShortField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jshort value);
    jint (*GetIntField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetIntField)(JNIEnv* env, jobject obj, jfieldID fieldID, jint value);
    jint (*GetStaticIntField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticIntField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jint value);
    jlong (*GetLongField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetLongField)(JNIEnv* env, jobject obj, jfieldID fieldID, jlong value);
    jlong (*GetStaticLongField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticLongField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jlong value);
    jfloat (*GetFloatField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetFloatField)(JNIEnv* env, jobject obj, jfieldID fieldID, jfloat value);
    jfloat (*GetStaticFloatField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticFloatField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jfloat value);
    jdouble (*GetDoubleField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetDoubleField)(JNIEnv* env, jobject obj, jfieldID fieldID, jdouble value);
    jdouble (*GetStaticDoubleField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticDoubleField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jdouble value);
    jobject (*GetObjectField)(JNIEnv* env, jobject obj, jfieldID fieldID);
    void (*SetObjectField)(JNIEnv* env, jobject obj, jfieldID fieldID, jobject value);
    jobject (*GetStaticObjectField)(JNIEnv* env, jclass clazz, jfieldID fieldID);
    void (*SetStaticObjectField)(JNIEnv* env, jclass clazz, jfieldID fieldID, jobject value);
    jbooleanArray (*NewBooleanArray)(JNIEnv* env, jsize length);
    void (*GetBooleanArrayRegion)(JNIEnv* env, jbooleanArray array, jsize start, jsize len, jboolean* buf);
    void (*SetBooleanArrayRegion)(JNIEnv* env, jbooleanArray array, jsize start, jsize len, const jboolean* buf);
    jbyteArray (*NewByteArray)(JNIEnv* env, jsize length);
    void (*SetByteArrayRegion)(JNIEnv* env, jbyteArray array, jsize start, jsize len, const jbyte* buf);
    jcharArray (*NewCharArray)(JNIEnv* env, jsize length);
    void (*GetCharArrayRegion)(JNIEnv* env, jcharArray array, jsize start, jsize len, jchar* buf);
    void (*SetCharArrayRegion)(JNIEnv* env, jcharArray array, jsize start, jsize len, const jchar* buf);
    jshortArray (*NewShortArray)(JNIEnv* env, jsize length);
    void (*GetShortArrayRegion)(JNIEnv* env, jshortArray array, jsize start, jsize len, jshort* buf);
    void (*SetShortArrayRegion)(JNIEnv* env, jshortArray array, jsize start, jsize len, const jshort* buf);
    jintArray (*NewIntArray)(JNIEnv* env, jsize length);
    void (*GetIntArrayRegion)(JNIEnv* env, jintArray array, jsize start, jsize len, jint* buf);
    void (*SetIntArrayRegion)(JNIEnv* env, jintArray array, jsize start, jsize len, const jint* buf);
    jlongArray (*NewLongArray)(JNIEnv* env, jsize length);
    void (*GetLongArrayRegion)(JNIEnv* env, jlongArray array, jsize start, jsize len, jlong* buf);
    void (*SetLongArrayRegion)(JNIEnv* env, jlongArray array, jsize start, jsize len, const jlong* buf);
    jfloatArray (*NewFloatArray)(JNIEnv* env, jsize length);
    void (*GetFloatArrayRegion)(JNIEnv* env, jfloatArray array, jsize start, jsize len, jfloat* buf);
    void (*SetFloatArrayRegion)(JNIEnv* env, jfloatArray array, jsize start, jsize len, const jfloat* buf);
    jdoubleArray (*NewDoubleArray)(JNIEnv* env, jsize length);
    void (*GetDoubleArrayRegion)(JNIEnv* env, jdoubleArray array, jsize start, jsize len, jdouble* buf);
    void (*SetDoubleArrayRegion)(JNIEnv* env, jdoubleArray array, jsize start, jsize len, const jdouble* buf);
    jint (*RegisterNatives)(JNIEnv* env, jclass clazz, const JNINativeMethod* methods, jint nMethods);
    const char* (*GetStringUTFChars)(JNIEnv* env, jstring string, jboolean* isCopy);
    void (*ReleaseStringUTFChars)(JNIEnv* env, jstring string, const char* utf);
    jobject (*NewDirectByteBuffer)(JNIEnv* env, void* address, jlong capacity);
    void* (*GetDirectBufferAddress)(JNIEnv* env, jobject buf);
    jlong (*GetDirectBufferCapacity)(JNIEnv* env, jobject buf);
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
    jint Throw(jthrowable obj) {
        return functions->Throw(this, obj);
    }
    jboolean IsInstanceOf(jobject obj, jclass clazz) {
        return functions->IsInstanceOf(this, obj, clazz);
    }
    jclass GetObjectClass(jobject obj) {
        return functions->GetObjectClass(this, obj);
    }
    jobject AllocObject(jclass clazz) {
        return functions->AllocObject(this, clazz);
    }
    jobject NewObjectA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->NewObjectA(this, clazz, methodID, args);
    }
    jmethodID GetStaticMethodID(jclass clazz, const char* name, const char* sig) {
        return functions->GetStaticMethodID(this, clazz, name, sig);
    }
    jfieldID GetFieldID(jclass clazz, const char* name, const char* sig) {
        return functions->GetFieldID(this, clazz, name, sig);
    }
    jfieldID GetStaticFieldID(jclass clazz, const char* name, const char* sig) {
        return functions->GetStaticFieldID(this, clazz, name, sig);
    }
    jstring NewStringUTF(const char* bytes) {
        return functions->NewStringUTF(this, bytes);
    }
    jobjectArray NewObjectArray(jsize length, jclass elementClass, jobject initialElement) {
        return functions->NewObjectArray(this, length, elementClass, initialElement);
    }
    void SetObjectArrayElement(jobjectArray array, jsize index, jobject value) {
        functions->SetObjectArrayElement(this, array, index, value);
    }
    void* GetPrimitiveArrayCritical(jarray array, jboolean* isCopy) {
        return functions->GetPrimitiveArrayCritical(this, array, isCopy);
    }
    void ReleasePrimitiveArrayCritical(jarray array, void* carray, jint mode) {
        functions->ReleasePrimitiveArrayCritical(this, array, carray, mode);
    }
    jint MonitorEnter(jobject obj) {
        return functions->MonitorEnter(this, obj);
    }
    jint MonitorExit(jobject obj) {
        return functions->MonitorExit(this, obj);
    }
    void GetByteArrayRegion(jbyteArray array, jsize start, jsize len, jbyte* buf) {
        functions->GetByteArrayRegion(this, array, start, len, buf);
    }
    void CallVoidMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        functions->CallVoidMethodA(this, obj, methodID, args);
    }
    void CallStaticVoidMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        functions->CallStaticVoidMethodA(this, clazz, methodID, args);
    }
    void CallNonvirtualVoidMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        functions->CallNonvirtualVoidMethodA(this, obj, clazz, methodID, args);
    }
    jboolean CallBooleanMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallBooleanMethodA(this, obj, methodID, args);
    }
    jboolean CallStaticBooleanMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticBooleanMethodA(this, clazz, methodID, args);
    }
    jboolean CallNonvirtualBooleanMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualBooleanMethodA(this, obj, clazz, methodID, args);
    }
    jbyte CallByteMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallByteMethodA(this, obj, methodID, args);
    }
    jbyte CallStaticByteMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticByteMethodA(this, clazz, methodID, args);
    }
    jbyte CallNonvirtualByteMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualByteMethodA(this, obj, clazz, methodID, args);
    }
    jchar CallCharMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallCharMethodA(this, obj, methodID, args);
    }
    jchar CallStaticCharMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticCharMethodA(this, clazz, methodID, args);
    }
    jchar CallNonvirtualCharMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualCharMethodA(this, obj, clazz, methodID, args);
    }
    jshort CallShortMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallShortMethodA(this, obj, methodID, args);
    }
    jshort CallStaticShortMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticShortMethodA(this, clazz, methodID, args);
    }
    jshort CallNonvirtualShortMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualShortMethodA(this, obj, clazz, methodID, args);
    }
    jint CallStaticIntMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticIntMethodA(this, clazz, methodID, args);
    }
    jint CallNonvirtualIntMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualIntMethodA(this, obj, clazz, methodID, args);
    }
    jlong CallLongMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallLongMethodA(this, obj, methodID, args);
    }
    jlong CallStaticLongMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticLongMethodA(this, clazz, methodID, args);
    }
    jlong CallNonvirtualLongMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualLongMethodA(this, obj, clazz, methodID, args);
    }
    jfloat CallFloatMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallFloatMethodA(this, obj, methodID, args);
    }
    jfloat CallStaticFloatMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticFloatMethodA(this, clazz, methodID, args);
    }
    jfloat CallNonvirtualFloatMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualFloatMethodA(this, obj, clazz, methodID, args);
    }
    jdouble CallDoubleMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallDoubleMethodA(this, obj, methodID, args);
    }
    jdouble CallStaticDoubleMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticDoubleMethodA(this, clazz, methodID, args);
    }
    jdouble CallNonvirtualDoubleMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualDoubleMethodA(this, obj, clazz, methodID, args);
    }
    jobject CallObjectMethodA(jobject obj, jmethodID methodID, const jvalue* args) {
        return functions->CallObjectMethodA(this, obj, methodID, args);
    }
    jobject CallStaticObjectMethodA(jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallStaticObjectMethodA(this, clazz, methodID, args);
    }
    jobject CallNonvirtualObjectMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args) {
        return functions->CallNonvirtualObjectMethodA(this, obj, clazz, methodID, args);
    }
    jboolean GetBooleanField(jobject obj, jfieldID fieldID) {
        return functions->GetBooleanField(this, obj, fieldID);
    }
    void SetBooleanField(jobject obj, jfieldID fieldID, jboolean value) {
        functions->SetBooleanField(this, obj, fieldID, value);
    }
    jboolean GetStaticBooleanField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticBooleanField(this, clazz, fieldID);
    }
    void SetStaticBooleanField(jclass clazz, jfieldID fieldID, jboolean value) {
        functions->SetStaticBooleanField(this, clazz, fieldID, value);
    }
    jbyte GetByteField(jobject obj, jfieldID fieldID) {
        return functions->GetByteField(this, obj, fieldID);
    }
    void SetByteField(jobject obj, jfieldID fieldID, jbyte value) {
        functions->SetByteField(this, obj, fieldID, value);
    }
    jbyte GetStaticByteField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticByteField(this, clazz, fieldID);
    }
    void SetStaticByteField(jclass clazz, jfieldID fieldID, jbyte value) {
        functions->SetStaticByteField(this, clazz, fieldID, value);
    }
    jchar GetCharField(jobject obj, jfieldID fieldID) {
        return functions->GetCharField(this, obj, fieldID);
    }
    void SetCharField(jobject obj, jfieldID fieldID, jchar value) {
        functions->SetCharField(this, obj, fieldID, value);
    }
    jchar GetStaticCharField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticCharField(this, clazz, fieldID);
    }
    void SetStaticCharField(jclass clazz, jfieldID fieldID, jchar value) {
        functions->SetStaticCharField(this, clazz, fieldID, value);
    }
    jshort GetShortField(jobject obj, jfieldID fieldID) {
        return functions->GetShortField(this, obj, fieldID);
    }
    void SetShortField(jobject obj, jfieldID fieldID, jshort value) {
        functions->SetShortField(this, obj, fieldID, value);
    }
    jshort GetStaticShortField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticShortField(this, clazz, fieldID);
    }
    void SetStaticShortField(jclass clazz, jfieldID fieldID, jshort value) {
        functions->SetStaticShortField(this, clazz, fieldID, value);
    }
    jint GetIntField(jobject obj, jfieldID fieldID) {
        return functions->GetIntField(this, obj, fieldID);
    }
    void SetIntField(jobject obj, jfieldID fieldID, jint value) {
        functions->SetIntField(this, obj, fieldID, value);
    }
    jint GetStaticIntField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticIntField(this, clazz, fieldID);
    }
    void SetStaticIntField(jclass clazz, jfieldID fieldID, jint value) {
        functions->SetStaticIntField(this, clazz, fieldID, value);
    }
    jlong GetLongField(jobject obj, jfieldID fieldID) {
        return functions->GetLongField(this, obj, fieldID);
    }
    void SetLongField(jobject obj, jfieldID fieldID, jlong value) {
        functions->SetLongField(this, obj, fieldID, value);
    }
    jlong GetStaticLongField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticLongField(this, clazz, fieldID);
    }
    void SetStaticLongField(jclass clazz, jfieldID fieldID, jlong value) {
        functions->SetStaticLongField(this, clazz, fieldID, value);
    }
    jfloat GetFloatField(jobject obj, jfieldID fieldID) {
        return functions->GetFloatField(this, obj, fieldID);
    }
    void SetFloatField(jobject obj, jfieldID fieldID, jfloat value) {
        functions->SetFloatField(this, obj, fieldID, value);
    }
    jfloat GetStaticFloatField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticFloatField(this, clazz, fieldID);
    }
    void SetStaticFloatField(jclass clazz, jfieldID fieldID, jfloat value) {
        functions->SetStaticFloatField(this, clazz, fieldID, value);
    }
    jdouble GetDoubleField(jobject obj, jfieldID fieldID) {
        return functions->GetDoubleField(this, obj, fieldID);
    }
    void SetDoubleField(jobject obj, jfieldID fieldID, jdouble value) {
        functions->SetDoubleField(this, obj, fieldID, value);
    }
    jdouble GetStaticDoubleField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticDoubleField(this, clazz, fieldID);
    }
    void SetStaticDoubleField(jclass clazz, jfieldID fieldID, jdouble value) {
        functions->SetStaticDoubleField(this, clazz, fieldID, value);
    }
    jobject GetObjectField(jobject obj, jfieldID fieldID) {
        return functions->GetObjectField(this, obj, fieldID);
    }
    void SetObjectField(jobject obj, jfieldID fieldID, jobject value) {
        functions->SetObjectField(this, obj, fieldID, value);
    }
    jobject GetStaticObjectField(jclass clazz, jfieldID fieldID) {
        return functions->GetStaticObjectField(this, clazz, fieldID);
    }
    void SetStaticObjectField(jclass clazz, jfieldID fieldID, jobject value) {
        functions->SetStaticObjectField(this, clazz, fieldID, value);
    }
    jbooleanArray NewBooleanArray(jsize length) {
        return functions->NewBooleanArray(this, length);
    }
    void GetBooleanArrayRegion(jbooleanArray array, jsize start, jsize len, jboolean* buf) {
        functions->GetBooleanArrayRegion(this, array, start, len, buf);
    }
    void SetBooleanArrayRegion(jbooleanArray array, jsize start, jsize len, const jboolean* buf) {
        functions->SetBooleanArrayRegion(this, array, start, len, buf);
    }
    jbyteArray NewByteArray(jsize length) {
        return functions->NewByteArray(this, length);
    }
    void SetByteArrayRegion(jbyteArray array, jsize start, jsize len, const jbyte* buf) {
        functions->SetByteArrayRegion(this, array, start, len, buf);
    }
    jcharArray NewCharArray(jsize length) {
        return functions->NewCharArray(this, length);
    }
    void GetCharArrayRegion(jcharArray array, jsize start, jsize len, jchar* buf) {
        functions->GetCharArrayRegion(this, array, start, len, buf);
    }
    void SetCharArrayRegion(jcharArray array, jsize start, jsize len, const jchar* buf) {
        functions->SetCharArrayRegion(this, array, start, len, buf);
    }
    jshortArray NewShortArray(jsize length) {
        return functions->NewShortArray(this, length);
    }
    void GetShortArrayRegion(jshortArray array, jsize start, jsize len, jshort* buf) {
        functions->GetShortArrayRegion(this, array, start, len, buf);
    }
    void SetShortArrayRegion(jshortArray array, jsize start, jsize len, const jshort* buf) {
        functions->SetShortArrayRegion(this, array, start, len, buf);
    }
    jintArray NewIntArray(jsize length) {
        return functions->NewIntArray(this, length);
    }
    void GetIntArrayRegion(jintArray array, jsize start, jsize len, jint* buf) {
        functions->GetIntArrayRegion(this, array, start, len, buf);
    }
    void SetIntArrayRegion(jintArray array, jsize start, jsize len, const jint* buf) {
        functions->SetIntArrayRegion(this, array, start, len, buf);
    }
    jlongArray NewLongArray(jsize length) {
        return functions->NewLongArray(this, length);
    }
    void GetLongArrayRegion(jlongArray array, jsize start, jsize len, jlong* buf) {
        functions->GetLongArrayRegion(this, array, start, len, buf);
    }
    void SetLongArrayRegion(jlongArray array, jsize start, jsize len, const jlong* buf) {
        functions->SetLongArrayRegion(this, array, start, len, buf);
    }
    jfloatArray NewFloatArray(jsize length) {
        return functions->NewFloatArray(this, length);
    }
    void GetFloatArrayRegion(jfloatArray array, jsize start, jsize len, jfloat* buf) {
        functions->GetFloatArrayRegion(this, array, start, len, buf);
    }
    void SetFloatArrayRegion(jfloatArray array, jsize start, jsize len, const jfloat* buf) {
        functions->SetFloatArrayRegion(this, array, start, len, buf);
    }
    jdoubleArray NewDoubleArray(jsize length) {
        return functions->NewDoubleArray(this, length);
    }
    void GetDoubleArrayRegion(jdoubleArray array, jsize start, jsize len, jdouble* buf) {
        functions->GetDoubleArrayRegion(this, array, start, len, buf);
    }
    void SetDoubleArrayRegion(jdoubleArray array, jsize start, jsize len, const jdouble* buf) {
        functions->SetDoubleArrayRegion(this, array, start, len, buf);
    }
    const char* GetStringUTFChars(jstring string, jboolean* isCopy) {
        return functions->GetStringUTFChars(this, string, isCopy);
    }
    void ReleaseStringUTFChars(jstring string, const char* utf) {
        functions->ReleaseStringUTFChars(this, string, utf);
    }
    jobject NewDirectByteBuffer(void* address, jlong capacity) {
        return functions->NewDirectByteBuffer(this, address, capacity);
    }
    void* GetDirectBufferAddress(jobject buf) {
        return functions->GetDirectBufferAddress(this, buf);
    }
    jlong GetDirectBufferCapacity(jobject buf) {
        return functions->GetDirectBufferCapacity(this, buf);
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
