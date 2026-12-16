package com.shield.rt;

import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure-Java process filter and manifest {@code <meta-data>} reader.
 *
 * <p>Kept separate from {@link NativeBridge} so skipped helper processes
 * (isolated WebView/sandboxed processes or processes listed in
 * {@code com.shield.skip_processes}) return before {@code libshield.so}
 * or {@code assets/shield.dat} are ever loaded.
 */
final class ProcessFilter {

    static final String META_SKIP_PROCESSES = "com.shield.skip_processes";

    private ProcessFilter() {
    }

    static boolean shouldSkipProcess(ApplicationInfo aInfo, String skipProcessesCsv) {
        if (isIsolatedProcess()) {
            return true;
        }
        if (skipProcessesCsv == null || skipProcessesCsv.isEmpty()) {
            return false;
        }
        String processName = currentProcessName();
        if (processName == null || processName.isEmpty()) {
            return false;
        }
        String pkg = aInfo != null ? aInfo.packageName : null;
        String[] entries = skipProcessesCsv.split(",");
        for (String raw : entries) {
            String pattern = raw.trim();
            if (pattern.isEmpty()) {
                continue;
            }
            if (pattern.startsWith(":")) {
                if (processName.endsWith(pattern)) {
                    return true;
                }
                if (pkg != null && processName.equals(pkg + pattern)) {
                    return true;
                }
            } else if (pattern.endsWith("*")) {
                String prefix = pattern.substring(0, pattern.length() - 1);
                if (processName.startsWith(prefix)) {
                    return true;
                }
            } else if (processName.equals(pattern)) {
                return true;
            }
        }
        return false;
    }

    static boolean isIsolatedProcess() {
        if (Build.VERSION.SDK_INT >= 28) {
            return Process.isIsolated();
        }
        int appId = Process.myUid() % 100000;
        return appId >= 99000 && appId <= 99999;
    }

    static String currentProcessName() {
        if (Build.VERSION.SDK_INT >= 28) {
            String name = Application.getProcessName();
            if (name != null && !name.isEmpty()) {
                return name;
            }
        }
        try (FileInputStream in = new FileInputStream("/proc/self/cmdline")) {
            byte[] buf = new byte[256];
            int n = in.read(buf);
            if (n > 0) {
                int len = 0;
                while (len < n && buf[len] != 0) {
                    len++;
                }
                return new String(buf, 0, len, StandardCharsets.UTF_8).trim();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    static String readMetaValue(Context context, ApplicationInfo aInfo, String key) {
        if (aInfo != null && aInfo.metaData != null) {
            String val = aInfo.metaData.getString(key);
            if (val != null) {
                return val;
            }
        }
        if (context != null) {
            try {
                ApplicationInfo full = context.getPackageManager()
                        .getApplicationInfo(context.getPackageName(), PackageManager.GET_META_DATA);
                Bundle meta = full.metaData;
                if (meta != null) {
                    String val = meta.getString(key);
                    if (val != null) {
                        return val;
                    }
                }
            } catch (Exception ignored) {
            }
        }
        String apkPath = aInfo != null ? aInfo.sourceDir : null;
        if (apkPath == null && context != null && context.getApplicationInfo() != null) {
            apkPath = context.getApplicationInfo().sourceDir;
        }
        return readManifestMetaData(apkPath).get(key);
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
        String[] result = new String[count];
        for (int i = 0; i < count; i++) {
            int entryOff = u32(b, off + hdrSize + i * 4);
            if (entryOff < 0) {
                continue;
            }
            int pos = off + stringsStart + entryOff;
            if (pos < off || pos >= off + size) {
                continue;
            }
            if (utf8) {
                pos += length8Len(b, pos);
                int byteLen = readLength8(b, pos);
                pos += length8Len(b, pos);
                if (byteLen >= 0 && pos + byteLen <= off + size) {
                    result[i] = new String(b, pos, byteLen, StandardCharsets.UTF_8);
                }
            } else {
                int charLen = readLength16(b, pos);
                pos += length16Len(b, pos);
                int byteLen = charLen * 2;
                if (byteLen >= 0 && pos + byteLen <= off + size) {
                    result[i] = new String(b, pos, byteLen, StandardCharsets.UTF_16LE);
                }
            }
        }
        return result;
    }

    private static int readLength8(byte[] b, int pos) {
        int v = b[pos] & 0xff;
        if ((v & 0x80) != 0 && pos + 1 < b.length) {
            return ((v & 0x7f) << 8) | (b[pos + 1] & 0xff);
        }
        return v;
    }

    private static int length8Len(byte[] b, int pos) {
        return (b[pos] & 0x80) != 0 ? 2 : 1;
    }

    private static int readLength16(byte[] b, int pos) {
        int v = u16(b, pos);
        if ((v & 0x8000) != 0 && pos + 3 < b.length) {
            return ((v & 0x7fff) << 16) | u16(b, pos + 2);
        }
        return v;
    }

    private static int length16Len(byte[] b, int pos) {
        return (u16(b, pos) & 0x8000) != 0 ? 4 : 2;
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
