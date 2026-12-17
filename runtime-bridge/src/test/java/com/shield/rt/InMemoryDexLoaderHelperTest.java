package com.shield.rt;

import java.nio.ByteBuffer;

/**
 * Standalone JVM test for {@link InMemoryDexLoaderHelper}.
 *
 * <p>Run with:
 * <pre>
 *   javac -d /tmp/rt-test \
 *     runtime-bridge/src/main/java/com/shield/rt/InMemoryDexLoaderHelper.java \
 *     runtime-bridge/src/test/java/com/shield/rt/InMemoryDexLoaderHelperTest.java
 *   java -cp /tmp/rt-test com.shield.rt.InMemoryDexLoaderHelperTest
 * </pre>
 */
public final class InMemoryDexLoaderHelperTest {

    /** Simulates Android 8.0 (API 26): only (ByteBuffer, ClassLoader). */
    public static final class FakeApi26Loader extends ClassLoader {
        final ByteBuffer buffer;

        public FakeApi26Loader(ByteBuffer buffer, ClassLoader parent) {
            super(parent);
            this.buffer = buffer;
        }
    }

    /** Simulates Android 8.1-9 (API 27-28): (ByteBuffer[], ClassLoader). */
    public static final class FakeApi27Loader extends ClassLoader {
        final ByteBuffer[] buffers;

        public FakeApi27Loader(ByteBuffer[] buffers, ClassLoader parent) {
            super(parent);
            this.buffers = buffers;
        }
    }

    /** Simulates Android 10+ (API 29+): (ByteBuffer[], String, ClassLoader). */
    public static final class FakeApi29Loader extends ClassLoader {
        final ByteBuffer[] buffers;
        final String librarySearchPath;

        public FakeApi29Loader(ByteBuffer[] buffers, String librarySearchPath, ClassLoader parent) {
            super(parent);
            this.buffers = buffers;
            this.librarySearchPath = librarySearchPath;
        }
    }

    private static void assertEq(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(msg + ": expected=" + expected + " actual=" + actual);
        }
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    public static void main(String[] args) throws Exception {
        // Mode selection across API levels.
        assertEq(
                InMemoryDexLoaderHelper.Mode.SINGLE_BUFFER_CTOR,
                InMemoryDexLoaderHelper.selectConstructorMode(26, null),
                "API 26 mode");
        assertEq(
                InMemoryDexLoaderHelper.Mode.SINGLE_BUFFER_CTOR,
                InMemoryDexLoaderHelper.selectConstructorMode(26, "/lib"),
                "API 26 ignores lib path");
        assertEq(
                InMemoryDexLoaderHelper.Mode.ARRAY_CTOR,
                InMemoryDexLoaderHelper.selectConstructorMode(27, null),
                "API 27 mode");
        assertEq(
                InMemoryDexLoaderHelper.Mode.ARRAY_CTOR,
                InMemoryDexLoaderHelper.selectConstructorMode(28, "/lib"),
                "API 28 mode");
        assertEq(
                InMemoryDexLoaderHelper.Mode.ARRAY_CTOR,
                InMemoryDexLoaderHelper.selectConstructorMode(29, null),
                "API 29 without lib path falls back to array ctor");
        assertEq(
                InMemoryDexLoaderHelper.Mode.ARRAY_WITH_LIB_PATH_CTOR,
                InMemoryDexLoaderHelper.selectConstructorMode(29, "/lib"),
                "API 29 with lib path");

        // API < 26 rejected.
        boolean threwBelow26 = false;
        try {
            InMemoryDexLoaderHelper.selectConstructorMode(25, null);
        } catch (IllegalStateException expected) {
            threwBelow26 = true;
        }
        assertTrue(threwBelow26, "API 25 must throw");

        ClassLoader parent = InMemoryDexLoaderHelperTest.class.getClassLoader();
        ByteBuffer b0 = ByteBuffer.allocateDirect(4);
        ByteBuffer b1 = ByteBuffer.allocateDirect(8);
        ByteBuffer b2 = ByteBuffer.allocateDirect(12);

        // API 26 single buffer.
        ClassLoader[] one26 = InMemoryDexLoaderHelper.createLoaders(
                FakeApi26Loader.class, 26, new ByteBuffer[]{b0}, parent, null);
        assertEq(1, one26.length, "API 26 single buffer loader count");
        assertTrue(((FakeApi26Loader) one26[0]).buffer == b0, "API 26 single buffer identity");

        // API 26 multi-buffer preserves ascending DEX order.
        ClassLoader[] multi26 = InMemoryDexLoaderHelper.createLoaders(
                FakeApi26Loader.class, 26, new ByteBuffer[]{b0, b1, b2}, parent, null);
        assertEq(3, multi26.length, "API 26 multi-buffer loader count");
        assertTrue(((FakeApi26Loader) multi26[0]).buffer == b0, "API 26 order[0]");
        assertTrue(((FakeApi26Loader) multi26[1]).buffer == b1, "API 26 order[1]");
        assertTrue(((FakeApi26Loader) multi26[2]).buffer == b2, "API 26 order[2]");

        // API 27-28 array ctor.
        ByteBuffer[] arr = new ByteBuffer[]{b0, b1};
        ClassLoader[] loaded27 = InMemoryDexLoaderHelper.createLoaders(
                FakeApi27Loader.class, 27, arr, parent, null);
        assertEq(1, loaded27.length, "API 27 loader count");
        assertEq(2, ((FakeApi27Loader) loaded27[0]).buffers.length, "API 27 buffer count");

        // API 29+ three-arg ctor.
        ClassLoader[] loaded29 = InMemoryDexLoaderHelper.createLoaders(
                FakeApi29Loader.class, 29, arr, parent, "/system/lib64");
        assertEq(1, loaded29.length, "API 29 loader count");
        assertEq("/system/lib64", ((FakeApi29Loader) loaded29[0]).librarySearchPath, "API 29 lib path");

        // API 29 fallback when 3-arg ctor is missing.
        ClassLoader[] fallback29 = InMemoryDexLoaderHelper.createLoaders(
                FakeApi27Loader.class, 29, arr, parent, "/system/lib64");
        assertEq(1, fallback29.length, "API 29 fallback loader count");
        assertEq(2, ((FakeApi27Loader) fallback29[0]).buffers.length, "API 29 fallback buffer count");

        // Empty buffers rejected.
        boolean threwEmpty = false;
        try {
            InMemoryDexLoaderHelper.createLoaders(
                    FakeApi26Loader.class, 26, new ByteBuffer[0], parent, null);
        } catch (IllegalStateException expected) {
            threwEmpty = true;
        }
        assertTrue(threwEmpty, "empty buffers must throw");

        System.out.println("InMemoryDexLoaderHelperTest passed");
    }
}
