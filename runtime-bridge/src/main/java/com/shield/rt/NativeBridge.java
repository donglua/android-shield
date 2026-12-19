package com.shield.rt;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;
import dalvik.system.DexClassLoader;
import dalvik.system.PathClassLoader;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Array;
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
            ClassLoader loader = createInMemoryDexClassLoaders(buffers, parent, librarySearchPath)[0];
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
                // API 26 uses (ByteBuffer, ClassLoader) per buffer; API 27-28
                // uses (ByteBuffer[], ClassLoader). Extracted dexElements are
                // merged in ascending DEX order into appLoader, which already
                // carries native library search paths.
                ClassLoader[] extractedLoaders =
                        createInMemoryDexClassLoaders(buffers, appLoader, null);
                mergeDexElements(appLoader, extractedLoaders);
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
            mergeDexElements(appLoader, new ClassLoader[]{fallbackLoader});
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

    private static ClassLoader[] createInMemoryDexClassLoaders(
            ByteBuffer[] buffers, ClassLoader parent, String librarySearchPath)
            throws Exception {
        Class<?> loaderClass = Class.forName("dalvik.system.InMemoryDexClassLoader");
        return InMemoryDexLoaderHelper.createLoaders(
                loaderClass, Build.VERSION.SDK_INT, buffers, parent, librarySearchPath);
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
            String[] abis = Process.is64Bit()
                    ? Build.SUPPORTED_64_BIT_ABIS
                    : Build.SUPPORTED_32_BIT_ABIS;
            if (abis == null || abis.length == 0) {
                abis = Build.SUPPORTED_ABIS;
            }
            for (String abi : abis) {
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

    private static void mergeDexElements(ClassLoader appLoader, ClassLoader[] extractedLoaders)
            throws Exception {
        Field pathListField = Class.forName("dalvik.system.BaseDexClassLoader")
                .getDeclaredField("pathList");
        pathListField.setAccessible(true);
        Object appPathList = pathListField.get(appLoader);
        if (appPathList == null) {
            throw new IllegalStateException("shield: class loader has no dex path list");
        }
        Field dexElementsField = appPathList.getClass().getDeclaredField("dexElements");
        dexElementsField.setAccessible(true);
        Object appElements = dexElementsField.get(appPathList);
        int appCount = Array.getLength(appElements);
        Object[] extractedArrays = new Object[extractedLoaders.length];
        int totalExtracted = 0;
        for (int i = 0; i < extractedLoaders.length; i++) {
            Object extractedPathList = pathListField.get(extractedLoaders[i]);
            if (extractedPathList == null) {
                throw new IllegalStateException("shield: class loader has no dex path list");
            }
            Object elems = dexElementsField.get(extractedPathList);
            extractedArrays[i] = elems;
            totalExtracted += Array.getLength(elems);
        }
        Object merged = Array.newInstance(
                appElements.getClass().getComponentType(),
                appCount + totalExtracted);
        System.arraycopy(appElements, 0, merged, 0, appCount);
        int offset = appCount;
        for (Object elems : extractedArrays) {
            int count = Array.getLength(elems);
            System.arraycopy(elems, 0, merged, offset, count);
            offset += count;
        }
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
        return ProcessFilter.readManifestMetaData(apkPath);
    }
}
