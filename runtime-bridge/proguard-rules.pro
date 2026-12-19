# Keep android-shield runtime bridge classes, native bindings, and JNI callback
# targets intact when R8/ProGuard processes the bridge or host APK.
#
# Reference: runtime-native/src/jni_onload.cpp registers natives against
# VmpRuntime, ShieldProvider, and NativeBridge by exact slash-form class name,
# and invokes VmpRuntime.readPayloadFallback() via GetStaticMethodID.

-keep class com.shield.rt.VmpRuntime {
    native <methods>;
    private static byte[] readPayloadFallback();
    static final int BRIDGE_PROTOCOL_VERSION;
}

-keep class com.shield.rt.ShieldProvider {
    <init>();
    native <methods>;
}

-keep class com.shield.rt.NativeBridge {
    native <methods>;
}

-keep class com.shield.rt.StubApplication {
    <init>();
}

-keep class com.shield.rt.StubAppComponentFactory {
    <init>();
}

-keep class com.shield.rt.InMemoryDexLoaderHelper {
    *;
}
