package com.shield.rt;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Bridge between virtualized method stubs and the native VMP
 * interpreter in {@code libshield.so}.
 *
 * <p>The class name and the ten {@code exec*} signatures are the
 * shared contract defined in {@code protocol/shld_spec.toml} and
 * {@code docs/shield-dex.md} section 6.1: generated stubs box their
 * arguments with the JDK {@code valueOf} overloads and dispatch to
 * the entry point matching the original return type, passing the
 * receiver separately so parameterless instance methods need no
 * argument array allocation.
 *
 * <p>Initialization loads the native library and hands the
 * application class loader to {@link #nativeInit(ClassLoader)},
 * which caches it for resolving application classes from native
 * threads and loads the {@code assets/shield.dat} payload. No
 * {@code Context} and no manifest changes are required unless
 * DEX extraction is enabled, in which case
 * {@link ShieldProvider} has already loaded the payload and
 * installed the extracted DEX files before this class runs.
 */
public final class VmpRuntime {

    static {
        System.loadLibrary("shield");
        nativeInit(VmpRuntime.class.getClassLoader());
    }

    private VmpRuntime() {
    }

    private static native void nativeInit(ClassLoader appClassLoader);

    /**
     * Fallback payload channel invoked from native code when the
     * payload cannot be located directly in the base APK (for
     * example under split APKs or customized containers). Returns
     * {@code null} when the resource is unavailable; the native
     * side then keeps the program unloaded and the {@code exec*}
     * entry points throw with the recorded load status.
     */
    private static byte[] readPayloadFallback() {
        ClassLoader loader = VmpRuntime.class.getClassLoader();
        if (loader == null) {
            return null;
        }
        InputStream in = loader.getResourceAsStream("assets/shield.dat");
        if (in == null) {
            return null;
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } catch (IOException e) {
            return null;
        } finally {
            try {
                in.close();
            } catch (IOException ignored) {
                // Nothing useful to do while tearing down the stream.
            }
        }
    }

    public static native void execVoid(int methodId, Object thiz, Object[] args);

    public static native boolean execBoolean(int methodId, Object thiz, Object[] args);

    public static native byte execByte(int methodId, Object thiz, Object[] args);

    public static native char execChar(int methodId, Object thiz, Object[] args);

    public static native short execShort(int methodId, Object thiz, Object[] args);

    public static native int execInt(int methodId, Object thiz, Object[] args);

    public static native long execLong(int methodId, Object thiz, Object[] args);

    public static native float execFloat(int methodId, Object thiz, Object[] args);

    public static native double execDouble(int methodId, Object thiz, Object[] args);

    public static native Object execObject(int methodId, Object thiz, Object[] args);
}
