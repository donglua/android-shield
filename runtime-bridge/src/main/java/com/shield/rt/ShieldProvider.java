package com.shield.rt;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import dalvik.system.DexClassLoader;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * Installs the encrypted secondary DEX files (`dexEncrypt`)
 * before any other provider or {@code Application.onCreate} runs.
 *
 * <p>{@code shield-cli protect} declares this provider in the
 * binary manifest with {@code android:exported="false"} and the
 * highest possible {@code android:initOrder}, extracts
 * {@code classes2.dex} and up into encrypted SHLD sections, and
 * appends the bridge DEX (this class plus {@link VmpRuntime}) as
 * the new {@code classes2.dex}. The primary DEX stays in place,
 * so the {@code Application} subclass and everything it touches
 * during attach must live there; manifest components and other
 * providers load after this one and resolve against the merged
 * class loader.
 *
 * <p>Decryption and inflation happen in native code
 * ({@link #nativeInstallDex}); this class only merges the
 * returned DEX bytes into the application class loader's
 * {@code dexElements}. API 26+ loads them in memory via
 * {@code InMemoryDexClassLoader} (reached reflectively so the
 * bridge still compiles and runs on the API 24 floor); API 24/25
 * write them to the private code cache and use
 * {@link DexClassLoader}. Every failure throws
 * {@link IllegalStateException} from {@link #onCreate}: starting
 * without the extracted code would fail later with missing
 * classes far from the cause.
 */
public final class ShieldProvider extends ContentProvider {

    private static boolean installed;

    static {
        System.loadLibrary("shield");
    }

    @Override
    public boolean onCreate() {
        synchronized (ShieldProvider.class) {
            if (installed) {
                return true;
            }
            Context context = getContext();
            if (context == null) {
                throw new IllegalStateException(
                        "shield: provider has no context; cannot install extracted dex");
            }
            byte[] payload = readPayload(context);
            byte[][] dexes = nativeInstallDex(payload, context.getClassLoader());
            if (dexes == null || dexes.length == 0) {
                throw new IllegalStateException(
                        "shield: no extracted dex returned by native runtime");
            }
            installDexes(context, dexes);
            installed = true;
            return true;
        }
    }

    private static native byte[][] nativeInstallDex(byte[] payload, ClassLoader loader);

    private static byte[] readPayload(Context context) {
        try (InputStream in = context.getAssets().open("shield.dat")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(
                    "shield: cannot read assets/shield.dat payload", e);
        }
    }

    private static void installDexes(Context context, byte[][] dexes) {
        ClassLoader appLoader = context.getClassLoader();
        if (appLoader == null) {
            throw new IllegalStateException(
                    "shield: application class loader is unavailable");
        }
        try {
            ClassLoader[] extractedLoaders = Build.VERSION.SDK_INT >= 26
                    ? inMemoryLoaders(dexes, appLoader)
                    : new ClassLoader[]{fileLoader(context, dexes, appLoader)};
            mergeDexElements(appLoader, extractedLoaders);
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException(
                    "shield: failed to install extracted dex into class loader", e);
        }
    }

    /**
     * API 26+: in-memory DEX, no plaintext touches disk. API 26 uses
     * {@code (ByteBuffer, ClassLoader)} per buffer; API 27+ uses
     * {@code (ByteBuffer[], ClassLoader)}.
     */
    private static ClassLoader[] inMemoryLoaders(byte[][] dexes, ClassLoader parent)
            throws Exception {
        ByteBuffer[] buffers = new ByteBuffer[dexes.length];
        for (int i = 0; i < dexes.length; i++) {
            // InMemoryDexClassLoader requires direct buffers.
            ByteBuffer buffer = ByteBuffer.allocateDirect(dexes[i].length);
            buffer.put(dexes[i]);
            buffer.flip();
            buffers[i] = buffer;
        }
        Class<?> loaderClass = Class.forName("dalvik.system.InMemoryDexClassLoader");
        return InMemoryDexLoaderHelper.createLoaders(
                loaderClass, Build.VERSION.SDK_INT, buffers, parent, null);
    }

    /**
     * API 24/25 fallback: DEX files land in the private code
     * cache (read-only after writing) for {@link DexClassLoader}.
     */
    private static ClassLoader fileLoader(Context context, byte[][] dexes,
                                          ClassLoader parent) throws IOException {
        File dir = new File(context.getCodeCacheDir(), "shield-dex");
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IllegalStateException(
                    "shield: cannot create dex cache directory " + dir);
        }
        List<String> paths = new ArrayList<>();
        for (int i = 0; i < dexes.length; i++) {
            File file = new File(dir, "classes" + (i + 2) + ".dex");
            try (FileOutputStream out = new FileOutputStream(file)) {
                out.write(dexes[i]);
            }
            if (!file.setReadOnly()) {
                throw new IllegalStateException(
                        "shield: cannot make extracted dex read-only: " + file);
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
        return new DexClassLoader(
                joined.toString(), dir.getAbsolutePath(), null, parent);
    }

    /**
     * Append the extracted loader's {@code dexElements} to the
     * application loader's, preserving the original element order
     * (primary DEX and bridge DEX keep precedence).
     */
    private static void mergeDexElements(ClassLoader appLoader,
                                         ClassLoader[] extractedLoaders)
            throws Exception {
        Field pathListField = Class.forName("dalvik.system.BaseDexClassLoader")
                .getDeclaredField("pathList");
        pathListField.setAccessible(true);
        Object appPathList = pathListField.get(appLoader);
        if (appPathList == null) {
            throw new IllegalStateException(
                    "shield: class loader has no dex path list");
        }
        Field dexElementsField =
                appPathList.getClass().getDeclaredField("dexElements");
        dexElementsField.setAccessible(true);
        Object appElements = dexElementsField.get(appPathList);
        int appCount = Array.getLength(appElements);
        Object[] extractedArrays = new Object[extractedLoaders.length];
        int totalExtracted = 0;
        for (int i = 0; i < extractedLoaders.length; i++) {
            Object extractedPathList = pathListField.get(extractedLoaders[i]);
            if (extractedPathList == null) {
                throw new IllegalStateException(
                        "shield: class loader has no dex path list");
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

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        throw new UnsupportedOperationException("shield provider serves no data");
    }

    @Override
    public String getType(Uri uri) {
        throw new UnsupportedOperationException("shield provider serves no data");
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("shield provider serves no data");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("shield provider serves no data");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection,
                      String[] selectionArgs) {
        throw new UnsupportedOperationException("shield provider serves no data");
    }
}
