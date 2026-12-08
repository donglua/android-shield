#include <jni.h>

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)vm;
    (void)reserved;

    // RegisterNatives is wired to VmpRuntime when the bridge is introduced.
    return JNI_VERSION_1_6;
}
