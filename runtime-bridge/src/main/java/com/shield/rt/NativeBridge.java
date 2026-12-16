package com.shield.rt;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import dalvik.system.DexClassLoader;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * Native DEX mounting bridge shared by {@link StubAppComponentFactory}
 * (API 28+) and {@link StubApplication} (API 24-27 fallback).
 */
final class NativeBridge {

    static {
        System.loadLibrary("shield");
    }

    private static volatile boolean mounted;
    private static volatile ClassLoader mountedLoader;

    private NativeBridge() {
    }

    static native ByteBuffer[] nativeMountDex(String apkPath, ClassLoader appClassLoader);

    static native void nativeSetAppClassLoader(ClassLoader appClassLoader);

    static boolean isMounted() {
        return mounted;
    }

    /**
     * API 29+ path: decrypt all extracted DEXes into direct ByteBuffers and
     * construct an {@code InMemoryDexClassLoader} without reflection on
     * hidden {@code pathList} / {@code dexElements} fields.
     */
    static synchronized ClassLoader mountInMemory(String apkPath, ClassLoader parent) {
        if (mounted && mountedLoader != null) {
            return mountedLoader;
        }
        ByteBuffer[] buffers = nativeMountDex(apkPath, parent);
        if (buffers == null || buffers.length == 0) {
            throw new IllegalStateException("shield: nativeMountDex returned no DEX buffers");
        }
        try {
            ClassLoader loader = createInMemoryDexClassLoader(buffers, parent);
            nativeSetAppClassLoader(loader);
            mounted = true;
            mountedLoader = loader;
            return loader;
        } catch (Exception e) {
            throw new IllegalStateException("shield: failed to construct InMemoryDexClassLoader", e);
        }
    }

    /**
     * API 24-28 path: decrypt DEXes and merge their {@code dexElements}
     * into {@code appLoader} (using {@code InMemoryDexClassLoader} on API 26-28
     * and {@link DexClassLoader} over private code cache on API 24-25).
     */
    static synchronized void mountAndMerge(Context context, String apkPath, ClassLoader appLoader) {
        if (mounted) {
            return;
        }
        if (appLoader == null) {
            throw new IllegalStateException("shield: application class loader is unavailable");
        }
        ByteBuffer[] buffers = nativeMountDex(apkPath, appLoader);
        if (buffers == null || buffers.length == 0) {
            throw new IllegalStateException("shield: nativeMountDex returned no DEX buffers");
        }
        try {
            ClassLoader extractedLoader = Build.VERSION.SDK_INT >= 26
                    ? createInMemoryDexClassLoader(buffers, appLoader)
                    : fileLoader(context, buffers, appLoader);
            mergeDexElements(appLoader, extractedLoader);
            mounted = true;
            mountedLoader = appLoader;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("shield: failed to mount extracted DEX into class loader", e);
        }
    }

    private static ClassLoader createInMemoryDexClassLoader(ByteBuffer[] buffers, ClassLoader parent)
            throws Exception {
        Class<?> loaderClass = Class.forName("dalvik.system.InMemoryDexClassLoader");
        Constructor<?> constructor =
                loaderClass.getConstructor(ByteBuffer[].class, ClassLoader.class);
        return (ClassLoader) constructor.newInstance(buffers, parent);
    }

    private static ClassLoader fileLoader(Context context, ByteBuffer[] buffers, ClassLoader parent)
            throws IOException {
        if (context == null) {
            throw new IllegalStateException("shield: context required for API <26 DEX cache");
        }
        File dir = new File(context.getCodeCacheDir(), "shield-dex");
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IllegalStateException("shield: cannot create dex cache directory " + dir);
        }
        List<String> paths = new ArrayList<>();
        byte[] copyBuf = new byte[8192];
        for (int i = 0; i < buffers.length; i++) {
            String name = i == 0 ? "classes.dex" : ("classes" + (i + 1) + ".dex");
            File file = new File(dir, name);
            ByteBuffer dup = buffers[i].duplicate();
            try (FileOutputStream out = new FileOutputStream(file)) {
                while (dup.hasRemaining()) {
                    int chunk = Math.min(dup.remaining(), copyBuf.length);
                    dup.get(copyBuf, 0, chunk);
                    out.write(copyBuf, 0, chunk);
                }
            }
            if (!file.setReadOnly()) {
                throw new IllegalStateException("shield: cannot make extracted dex read-only: " + file);
            }
            paths.add(file.getAbsolutePath());
        }
        StringBuilder joined = new StringBuilder();
        for (String path : paths) {
            if (joined.length() > 0) {
                joined.append(File.pathSeparator);
            }
            joined.append(path);
        }
        return new DexClassLoader(joined.toString(), dir.getAbsolutePath(), null, parent);
    }

    private static void mergeDexElements(ClassLoader appLoader, ClassLoader extractedLoader)
            throws Exception {
        Field pathListField = Class.forName("dalvik.system.BaseDexClassLoader")
                .getDeclaredField("pathList");
        pathListField.setAccessible(true);
        Object appPathList = pathListField.get(appLoader);
        Object extractedPathList = pathListField.get(extractedLoader);
        if (appPathList == null || extractedPathList == null) {
            throw new IllegalStateException("shield: class loader has no dex path list");
        }
        Field dexElementsField = appPathList.getClass().getDeclaredField("dexElements");
        dexElementsField.setAccessible(true);
        Object appElements = dexElementsField.get(appPathList);
        Object extractedElements = dexElementsField.get(extractedPathList);
        int appCount = Array.getLength(appElements);
        int extractedCount = Array.getLength(extractedElements);
        Object merged = Array.newInstance(
                appElements.getClass().getComponentType(),
                appCount + extractedCount);
        System.arraycopy(appElements, 0, merged, 0, appCount);
        System.arraycopy(extractedElements, 0, merged, appCount, extractedCount);
        dexElementsField.set(appPathList, merged);
    }

    /**
     * API 28 fallback: {@code instantiateApplication} does not receive
     * {@link ApplicationInfo}, so read {@code mBoundApplication.appInfo}
     * from {@code ActivityThread.currentActivityThread()}.
     */
    static ApplicationInfo resolveApplicationInfoFromActivityThread() {
        try {
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Object at = atClass.getMethod("currentActivityThread").invoke(null);
            if (at == null) {
                return null;
            }
            Field boundField = atClass.getDeclaredField("mBoundApplication");
            boundField.setAccessible(true);
            Object boundApp = boundField.get(at);
            if (boundApp == null) {
                return null;
            }
            Field appInfoField = boundApp.getClass().getDeclaredField("appInfo");
            appInfoField.setAccessible(true);
            return (ApplicationInfo) appInfoField.get(boundApp);
        } catch (Exception ignored) {
            return null;
        }
    }
}
