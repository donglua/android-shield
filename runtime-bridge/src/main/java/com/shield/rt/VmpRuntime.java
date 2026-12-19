package com.shield.rt;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Bridge between virtualized method stubs and the native VMP
 * interpreter in {@code libshield.so}.
 *
 * <p>The class name and the nine {@code exec*} signatures are the
 * shared contract defined in {@code protocol/shld_spec.toml} and
 * {@code docs/shield-dex.md} section 6.1. Generated stubs pass
 * scalar arguments unboxed as raw {@code long} bit patterns (float
 * bits in the low 32 bits) and reference arguments directly, in
 * three tiers by parameter shape: {@code exec0*} for parameterless
 * methods, {@code execFast*} for up to four scalars and two
 * references in registers, and {@code execArr*} with a
 * {@code long[]} / {@code Object[]} pair (either may be
 * {@code null} when that parameter class is empty) otherwise. The
 * return channel is {@code V} (void), {@code J} (every scalar
 * return kind as a normalized {@code long} bit pattern), or
 * {@code L} (reference). Tier 0 and Tier 1 allocate nothing.
 *
 * <p>Initialization loads the native library and hands the
 * application class loader to {@link #nativeInit(ClassLoader)},
 * which caches it for resolving application classes from native
 * threads and loads the {@code assets/shield.dat} payload. No
 * {@code Context} and no manifest changes are required unless
 * DEX extraction is enabled, in which case
 * {@link StubAppComponentFactory} / {@link StubApplication} (or
 * legacy {@link ShieldProvider}) has already loaded the payload
 * and installed the extracted DEX files before this class runs.
 */
public final class VmpRuntime {

    /**
     * Must match {@code spec_version} in {@code protocol/shld_spec.toml}
     * (exposed by native {@code libshield.so} via {@link #nativeProtocolVersion()}).
     */
    static final int BRIDGE_PROTOCOL_VERSION = 1;

    static {
        System.loadLibrary("shield");
        int nativeVersion = nativeProtocolVersion();
        if (nativeVersion != BRIDGE_PROTOCOL_VERSION) {
            throw new IllegalStateException(
                    "shield: bridge protocol version mismatch (bridge="
                            + BRIDGE_PROTOCOL_VERSION + ", native=" + nativeVersion + ")");
        }
        nativeInit(VmpRuntime.class.getClassLoader());
    }

    private VmpRuntime() {
    }

    private static native int nativeProtocolVersion();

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

    public static native void exec0V(int methodId, Object thiz);

    public static native long exec0J(int methodId, Object thiz);

    public static native Object exec0L(int methodId, Object thiz);

    public static native void execFastV(int methodId, Object thiz,
                                        long s0, long s1, long s2, long s3,
                                        Object r0, Object r1);

    public static native long execFastJ(int methodId, Object thiz,
                                        long s0, long s1, long s2, long s3,
                                        Object r0, Object r1);

    public static native Object execFastL(int methodId, Object thiz,
                                          long s0, long s1, long s2, long s3,
                                          Object r0, Object r1);

    public static native void execArrV(int methodId, Object thiz,
                                       long[] scalars, Object[] refs);

    public static native long execArrJ(int methodId, Object thiz,
                                       long[] scalars, Object[] refs);

    public static native Object execArrL(int methodId, Object thiz,
                                         long[] scalars, Object[] refs);
}
