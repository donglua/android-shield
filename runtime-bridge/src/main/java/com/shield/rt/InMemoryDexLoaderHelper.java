package com.shield.rt;

import java.lang.reflect.Constructor;
import java.nio.ByteBuffer;

/**
 * Selects and invokes the right {@code dalvik.system.InMemoryDexClassLoader}
 * constructor for the running Android API level:
 * <ul>
 *   <li>API 29+: {@code (ByteBuffer[], String, ClassLoader)} when a native
 *       library search path is provided (falling back to the API 27-28
 *       constructor if absent).</li>
 *   <li>API 27-28: {@code (ByteBuffer[], ClassLoader)}.</li>
 *   <li>API 26: {@code (ByteBuffer, ClassLoader)} (the {@code ByteBuffer[]}
 *       overload was introduced in API 27). Multi-DEX apps receive one loader
 *       per buffer in ascending DEX order so callers can merge their
 *       {@code pathList.dexElements} in order without dropping plaintext DEXes
 *       to disk.</li>
 * </ul>
 *
 * <p>Kept free of {@code android.*} imports and native library loading so it
 * can be exercised directly by plain JVM unit tests.
 */
final class InMemoryDexLoaderHelper {

    enum Mode {
        SINGLE_BUFFER_CTOR,
        ARRAY_CTOR,
        ARRAY_WITH_LIB_PATH_CTOR,
    }

    private InMemoryDexLoaderHelper() {
    }

    static Mode selectConstructorMode(int sdkInt, String librarySearchPath) {
        if (sdkInt >= 29 && librarySearchPath != null) {
            return Mode.ARRAY_WITH_LIB_PATH_CTOR;
        }
        if (sdkInt >= 27) {
            return Mode.ARRAY_CTOR;
        }
        if (sdkInt == 26) {
            return Mode.SINGLE_BUFFER_CTOR;
        }
        throw new IllegalStateException(
                "shield: InMemoryDexClassLoader requires API 26+, got " + sdkInt);
    }

    static ClassLoader[] createLoaders(
            Class<?> loaderClass,
            int sdkInt,
            ByteBuffer[] buffers,
            ClassLoader parent,
            String librarySearchPath) throws Exception {
        if (buffers == null || buffers.length == 0) {
            throw new IllegalStateException("shield: no DEX buffers provided");
        }
        Mode mode = selectConstructorMode(sdkInt, librarySearchPath);
        if (mode == Mode.ARRAY_WITH_LIB_PATH_CTOR) {
            try {
                Constructor<?> constructor = loaderClass.getConstructor(
                        ByteBuffer[].class, String.class, ClassLoader.class);
                return new ClassLoader[]{
                        (ClassLoader) constructor.newInstance(buffers, librarySearchPath, parent)
                };
            } catch (NoSuchMethodException ignored) {
                // Fall through to the API 27-28 two-arg array constructor.
                mode = Mode.ARRAY_CTOR;
            }
        }
        if (mode == Mode.ARRAY_CTOR) {
            Constructor<?> constructor =
                    loaderClass.getConstructor(ByteBuffer[].class, ClassLoader.class);
            return new ClassLoader[]{
                    (ClassLoader) constructor.newInstance(buffers, parent)
            };
        }
        // API 26: only (ByteBuffer, ClassLoader) exists.
        Constructor<?> singleCtor =
                loaderClass.getConstructor(ByteBuffer.class, ClassLoader.class);
        if (buffers.length == 1) {
            return new ClassLoader[]{
                    (ClassLoader) singleCtor.newInstance(buffers[0], parent)
            };
        }
        ClassLoader[] loaders = new ClassLoader[buffers.length];
        for (int i = 0; i < buffers.length; i++) {
            loaders[i] = (ClassLoader) singleCtor.newInstance(buffers[i], parent);
        }
        return loaders;
    }
}
