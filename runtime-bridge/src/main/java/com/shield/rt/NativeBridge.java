package com.shield.rt;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import dalvik.system.DexClassLoader;
import dalvik.system.PathClassLoader;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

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
    static synchronized ClassLoader mountInMemory(
            String apkPath, ClassLoader parent, ApplicationInfo aInfo) {
        if (mounted && mountedLoader != null) {
            return mountedLoader;
        }
        ByteBuffer[] buffers = nativeMountDex(apkPath, parent);
        if (buffers == null || buffers.length == 0) {
            throw new IllegalStateException("shield: nativeMountDex returned no DEX buffers");
        }
        try {
            String librarySearchPath = buildLibrarySearchPath(aInfo, apkPath, parent);
            ClassLoader loader = createInMemoryDexClassLoader(buffers, parent, librarySearchPath);
            nativeSetAppClassLoader(loader);
            mounted = true;
            mountedLoader = loader;
            return loader;
        } catch (Exception e) {
            throw new IllegalStateException("shield: failed to construct InMemoryDexClassLoader", e);
        }
    }

    /**
     * API 24-28 path:
     * <ul>
     *   <li>API 26-28: decrypt DEXes into direct buffers, construct
     *       {@code InMemoryDexClassLoader}, and merge {@code dexElements}.</li>
     *   <li>API 24-25: write DEXes to private code cache and apply
     *       {@code NewClassLoaderInjector}-style {@link PathClassLoader}
     *       replacement (avoiding ART 7.x mixed-compilation / app-image
     *       issues), falling back to {@link DexClassLoader} +
     *       {@code mergeDexElements} if replacement fails.</li>
     * </ul>
     * Returns the active application {@link ClassLoader}.
     */
    static synchronized ClassLoader mountAndMerge(
            Context context, String apkPath, ClassLoader appLoader) {
        if (mounted && mountedLoader != null) {
            return mountedLoader;
        }
        if (appLoader == null) {
            throw new IllegalStateException("shield: application class loader is unavailable");
        }
        ByteBuffer[] buffers = nativeMountDex(apkPath, appLoader);
        if (buffers == null || buffers.length == 0) {
            throw new IllegalStateException("shield: nativeMountDex returned no DEX buffers");
        }
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                // API 26-28: keep the two-arg constructor; dexElements are
                // merged into appLoader, which already carries native paths.
                ClassLoader extractedLoader = createInMemoryDexClassLoader(buffers, appLoader, null);
                mergeDexElements(appLoader, extractedLoader);
                nativeSetAppClassLoader(appLoader);
                mounted = true;
                mountedLoader = appLoader;
                return appLoader;
            }
            List<String> dexPaths = writeDexCacheFiles(context, buffers);
            String joinedDexPath = joinPaths(dexPaths);
            ClassLoader replaced = tryInjectNewPathClassLoader(context, appLoader, joinedDexPath);
            if (replaced != null) {
                nativeSetAppClassLoader(replaced);
                mounted = true;
                mountedLoader = replaced;
                return replaced;
            }
            // Fallback if LoadedApk.mClassLoader replacement failed on an OEM ROM.
            File optDir = new File(context.getCodeCacheDir(), "shield-dex");
            ClassLoader fallbackLoader = new DexClassLoader(
                    joinedDexPath, optDir.getAbsolutePath(), null, appLoader);
            mergeDexElements(appLoader, fallbackLoader);
            nativeSetAppClassLoader(appLoader);
            mounted = true;
            mountedLoader = appLoader;
            return appLoader;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("shield: failed to mount extracted DEX into class loader", e);
        }
    }

    private static ClassLoader createInMemoryDexClassLoader(
            ByteBuffer[] buffers, ClassLoader parent, String librarySearchPath)
            throws Exception {
        Class<?> loaderClass = Class.forName("dalvik.system.InMemoryDexClassLoader");
        if (Build.VERSION.SDK_INT >= 29 && librarySearchPath != null) {
            try {
                Constructor<?> constructor = loaderClass.getConstructor(
                        ByteBuffer[].class, String.class, ClassLoader.class);
                return (ClassLoader) constructor.newInstance(buffers, librarySearchPath, parent);
            } catch (NoSuchMethodException ignored) {
                // Fall through to the two-arg constructor below.
            }
        }
        Constructor<?> constructor =
                loaderClass.getConstructor(ByteBuffer[].class, ClassLoader.class);
        return (ClassLoader) constructor.newInstance(buffers, parent);
    }

    /**
     * Native library search path for the API 29+ in-memory loader, which
     * otherwise cannot resolve {@code System.loadLibrary} for libraries
     * shipped in the APK. Collects, de-duplicated and in order: the
     * extracted native library directory, {@code base.apk!/lib/<abi>}
     * entries (for {@code extractNativeLibs=false}), and any paths the
     * parent loader already carries.
     */
    static String buildLibrarySearchPath(
            ApplicationInfo aInfo, String apkPath, ClassLoader parent) {
        LinkedHashSet<String> dirs = new LinkedHashSet<>();
        if (aInfo != null && aInfo.nativeLibraryDir != null
                && !aInfo.nativeLibraryDir.isEmpty()) {
            dirs.add(aInfo.nativeLibraryDir);
        }
        String sourceDir = apkPath != null && !apkPath.isEmpty()
                ? apkPath
                : (aInfo != null ? aInfo.sourceDir : null);
        if (sourceDir != null && !sourceDir.isEmpty()) {
            for (String abi : Build.SUPPORTED_ABIS) {
                if (abi != null && !abi.isEmpty()) {
                    dirs.add(sourceDir + "!/lib/" + abi);
                }
            }
        }
        collectParentNativeDirs(parent, dirs);
        return dirs.isEmpty() ? null : joinPaths(new ArrayList<>(dirs));
    }

    @SuppressWarnings("unchecked")
    private static void collectParentNativeDirs(ClassLoader loader, LinkedHashSet<String> dirs) {
        if (loader == null) {
            return;
        }
        try {
            Field pathListField = Class.forName("dalvik.system.BaseDexClassLoader")
                    .getDeclaredField("pathList");
            pathListField.setAccessible(true);
            Object pathList = pathListField.get(loader);
            if (pathList == null) {
                return;
            }
            Field nativeDirsField = pathList.getClass().getDeclaredField("nativeLibraryDirectories");
            nativeDirsField.setAccessible(true);
            Object dirsObj = nativeDirsField.get(pathList);
            if (dirsObj instanceof List<?>) {
                for (File dir : (List<File>) dirsObj) {
                    if (dir != null) {
                        dirs.add(dir.getAbsolutePath());
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static List<String> writeDexCacheFiles(Context context, ByteBuffer[] buffers)
            throws IOException {
        if (context == null) {
            throw new IllegalStateException("shield: context required for API <26 DEX cache");
        }
        File dir = new File(context.getCodeCacheDir(), "shield-dex");
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IllegalStateException("shield: cannot create dex cache directory " + dir);
        }
        List<String> paths = new ArrayList<>(buffers.length);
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
        return paths;
    }

    private static String joinPaths(List<String> paths) {
        StringBuilder joined = new StringBuilder();
        for (String path : paths) {
            if (joined.length() > 0) {
                joined.append(File.pathSeparator);
            }
            joined.append(path);
        }
        return joined.toString();
    }

    /**
     * Tinker {@code NewClassLoaderInjector} pattern for API 24-25:
     * create a fresh {@link PathClassLoader} chaining {@code appLoader}
     * (so shell classes remain singly-loaded) and swap it into
     * {@code LoadedApk.mClassLoader} and the thread context loader.
     */
    private static ClassLoader tryInjectNewPathClassLoader(
            Context context, ClassLoader appLoader, String dexPath) {
        try {
            String libSearchPath = extractNativeLibraryPath(context, appLoader);
            ClassLoader newLoader = new PathClassLoader(dexPath, libSearchPath, appLoader);
            if (!replaceLoadedApkClassLoader(context, newLoader)) {
                return null;
            }
            Thread.currentThread().setContextClassLoader(newLoader);
            return newLoader;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String extractNativeLibraryPath(Context context, ClassLoader appLoader) {
        LinkedHashSet<String> libDirs = new LinkedHashSet<>();
        collectParentNativeDirs(appLoader, libDirs);
        if (libDirs.isEmpty() && context != null && context.getApplicationInfo() != null) {
            String nativeLibDir = context.getApplicationInfo().nativeLibraryDir;
            if (nativeLibDir != null && !nativeLibDir.isEmpty()) {
                libDirs.add(nativeLibDir);
            }
        }
        return libDirs.isEmpty() ? null : joinPaths(new ArrayList<>(libDirs));
    }

    private static boolean replaceLoadedApkClassLoader(Context context, ClassLoader newLoader) {
        try {
            if (context == null) {
                return false;
            }
            Field pkgInfoField = context.getClass().getDeclaredField("mPackageInfo");
            pkgInfoField.setAccessible(true);
            Object loadedApk = pkgInfoField.get(context);
            if (loadedApk == null) {
                return false;
            }
            Field classLoaderField = loadedApk.getClass().getDeclaredField("mClassLoader");
            classLoaderField.setAccessible(true);
            classLoaderField.set(loadedApk, newLoader);
            return true;
        } catch (Exception ignored) {
            return false;
        }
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

    /**
     * Read {@code <application>} {@code <meta-data>} string entries directly
     * from binary {@code AndroidManifest.xml} inside {@code apkPath}. Used when
     * {@code ApplicationInfo.metaData} is {@code null} (e.g. inside
     * {@code AppComponentFactory.instantiateClassLoader} before a
     * {@code Context} exists).
     */
    static Map<String, String> readManifestMetaData(String apkPath) {
        Map<String, String> result = new HashMap<>();
        if (apkPath == null || apkPath.isEmpty()) {
            return result;
        }
        try (ZipFile zip = new ZipFile(apkPath)) {
            ZipEntry entry = zip.getEntry("AndroidManifest.xml");
            if (entry == null) {
                return result;
            }
            byte[] axml;
            try (InputStream in = zip.getInputStream(entry)) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                axml = out.toByteArray();
            }
            parseAxmlMetaData(axml, result);
        } catch (Exception ignored) {
        }
        return result;
    }

    private static void parseAxmlMetaData(byte[] b, Map<String, String> out) {
        if (b.length < 8 || u16(b, 0) != 0x0003) {
            return;
        }
        int rootHdr = u16(b, 2);
        long totalSizeL = u32(b, 4) & 0xffffffffL;
        int totalSize = (int) Math.min(b.length, totalSizeL);
        if (rootHdr < 8 || rootHdr > totalSize) {
            return;
        }
        String[] pool = null;
        int off = rootHdr;
        int depth = 0;
        boolean inApplication = false;
        int appDepth = -1;
        while (off + 8 <= totalSize) {
            int type = u16(b, off);
            int hdrSize = u16(b, off + 2);
            long sizeL = u32(b, off + 4) & 0xffffffffL;
            if (sizeL < 8 || off + sizeL > totalSize) {
                break;
            }
            int size = (int) sizeL;
            if (type == 0x0001 && pool == null) {
                pool = parseStringPool(b, off, size);
            } else if (type == 0x0102 && pool != null && hdrSize >= 16 && size >= 36) {
                depth++;
                int elemNameIdx = u32(b, off + 20);
                String elemName = (elemNameIdx >= 0 && elemNameIdx < pool.length) ? pool[elemNameIdx] : null;
                if (!inApplication && "application".equals(elemName)) {
                    inApplication = true;
                    appDepth = depth;
                } else if (inApplication && depth == appDepth + 1 && "meta-data".equals(elemName)) {
                    int attrStart = u16(b, off + 24);
                    int attrSize = u16(b, off + 26);
                    int attrCount = u16(b, off + 28);
                    int attrsAt = off + 16 + attrStart;
                    String key = null;
                    String val = null;
                    for (int i = 0; i < attrCount && attrSize >= 20; i++) {
                        int at = attrsAt + i * attrSize;
                        if (at < off || at + 20 > off + size) {
                            break;
                        }
                        int nameIdx = u32(b, at + 4);
                        int rawIdx = u32(b, at + 8);
                        int dataType = b[at + 15] & 0xff;
                        int data = u32(b, at + 16);
                        String attrName = (nameIdx >= 0 && nameIdx < pool.length) ? pool[nameIdx] : null;
                        int strIdx = (rawIdx != -1) ? rawIdx : (dataType == 0x03 ? data : -1);
                        String strVal = (strIdx >= 0 && strIdx < pool.length) ? pool[strIdx] : null;
                        if ("name".equals(attrName)) {
                            key = strVal;
                        } else if ("value".equals(attrName)) {
                            val = strVal;
                        }
                    }
                    if (key != null && val != null) {
                        out.put(key, val);
                    }
                }
            } else if (type == 0x0103 && size >= 24) {
                if (inApplication && depth == appDepth) {
                    inApplication = false;
                    appDepth = -1;
                }
                if (depth > 0) {
                    depth--;
                }
            }
            off += size;
        }
    }

    private static String[] parseStringPool(byte[] b, int off, int size) {
        if (size < 28) {
            return null;
        }
        int hdrSize = u16(b, off + 2);
        int count = u32(b, off + 8);
        int flags = u32(b, off + 16);
        int stringsStart = u32(b, off + 20);
        if (hdrSize < 28 || count < 0 || stringsStart < hdrSize || stringsStart > size) {
            return null;
        }
        if ((long) hdrSize + (long) count * 4L > size) {
            return null;
        }
        boolean utf8 = (flags & (1 << 8)) != 0;
        String[] pool = new String[count];
        int end = off + size;
        for (int i = 0; i < count; i++) {
            long rel = u32(b, off + hdrSize + i * 4) & 0xffffffffL;
            long atL = (long) off + (long) stringsStart + rel;
            if (atL < off || atL >= end) {
                return null;
            }
            int at = (int) atL;
            if (utf8) {
                int c = b[at++] & 0xff;
                if ((c & 0x80) != 0) {
                    if (at >= end) return null;
                    at++;
                }
                if (at >= end) return null;
                int byteLen = b[at++] & 0xff;
                if ((byteLen & 0x80) != 0) {
                    if (at >= end) return null;
                    byteLen = ((byteLen & 0x7f) << 8) | (b[at++] & 0xff);
                }
                if (byteLen < 0 || at + byteLen > end) return null;
                pool[i] = new String(b, at, byteLen, StandardCharsets.UTF_8);
            } else {
                if (at + 2 > end) return null;
                int len = u16(b, at);
                at += 2;
                if ((len & 0x8000) != 0) {
                    if (at + 2 > end) return null;
                    len = ((len & 0x7fff) << 16) | u16(b, at);
                    at += 2;
                }
                long byteLen = (long) len * 2L;
                if (len < 0 || at + byteLen > end) return null;
                pool[i] = new String(b, at, (int) byteLen, StandardCharsets.UTF_16LE);
            }
        }
        return pool;
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }

    private static int u32(byte[] b, int off) {
        return (b[off] & 0xff)
                | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16)
                | ((b[off + 3] & 0xff) << 24);
    }
}
