package com.shield.rt;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;

import java.util.Map;

/**
 * API 28+ standalone shell entry point.
 *
 * <p>On API 29+, {@link #instantiateClassLoader} decrypts and mounts
 * all extracted DEX files via {@code InMemoryDexClassLoader} before any
 * application class loads. On API 28, {@link #instantiateApplication}
 * mounts and merges them. When {@code className} is
 * {@link StubApplication}, it resolves the original {@code Application}
 * from {@code meta-data} (or directly from {@code AndroidManifest.xml}
 * when {@code ApplicationInfo.metaData} is {@code null}) so the real
 * {@code Application} is instantiated before any {@code ContentProvider}.
 */
public final class StubAppComponentFactory extends AppComponentFactory {

    static final String META_ORIGINAL_FACTORY = "com.shield.original_app_component_factory";

    private volatile ApplicationInfo cachedAppInfo;
    private volatile Map<String, String> cachedManifestMeta;
    private volatile AppComponentFactory delegate;
    private volatile boolean delegateResolved;
    private volatile boolean processSkipped;

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        cachedAppInfo = aInfo;
        String skipCsv = getMetaValue(aInfo, ProcessFilter.META_SKIP_PROCESSES);
        if (ProcessFilter.shouldSkipProcess(aInfo, skipCsv)) {
            processSkipped = true;
            if (ShieldLog.ENABLED) {
                ShieldLog.d("StubAppComponentFactory: skipping auxiliary process");
            }
            return cl;
        }
        String apkPath = aInfo != null ? aInfo.sourceDir : null;
        if (ShieldLog.ENABLED) {
            ShieldLog.d("StubAppComponentFactory: mounting in-memory dex");
        }
        ClassLoader appLoader = NativeBridge.mountInMemory(apkPath, cl, aInfo);
        AppComponentFactory orig = getOrLoadDelegate(appLoader, aInfo);
        if (orig != null) {
            ClassLoader custom = orig.instantiateClassLoader(appLoader, aInfo);
            if (custom != null) {
                if (custom != appLoader) {
                    NativeBridge.nativeSetAppClassLoader(custom);
                }
                return custom;
            }
        }
        return appLoader;
    }

    @Override
    public Application instantiateApplication(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        if (processSkipped) {
            String target = StubApplication.class.getName().equals(className)
                    ? Application.class.getName()
                    : className;
            return super.instantiateApplication(cl, target);
        }
        if (!NativeBridge.isMounted()) {
            ApplicationInfo aInfo = cachedAppInfo != null
                    ? cachedAppInfo
                    : NativeBridge.resolveApplicationInfoFromActivityThread();
            cachedAppInfo = aInfo;
            String skipCsv = getMetaValue(aInfo, ProcessFilter.META_SKIP_PROCESSES);
            if (ProcessFilter.shouldSkipProcess(aInfo, skipCsv)) {
                processSkipped = true;
                String target = StubApplication.class.getName().equals(className)
                        ? Application.class.getName()
                        : className;
                return super.instantiateApplication(cl, target);
            }
            String apkPath = aInfo != null ? aInfo.sourceDir : null;
            NativeBridge.mountAndMerge(null, apkPath, cl);
        }
        String targetClassName = className;
        if (StubApplication.class.getName().equals(className)) {
            ApplicationInfo aInfo = cachedAppInfo != null
                    ? cachedAppInfo
                    : NativeBridge.resolveApplicationInfoFromActivityThread();
            cachedAppInfo = aInfo;
            String origApp = getMetaValue(aInfo, StubApplication.META_ORIGINAL_APP);
            if (origApp != null && !origApp.isEmpty()
                    && !StubApplication.class.getName().equals(origApp)) {
                targetClassName = origApp;
            } else if (aInfo != null && aInfo.sourceDir != null && !aInfo.sourceDir.isEmpty()) {
                targetClassName = Application.class.getName();
            }
        }
        AppComponentFactory orig = getOrLoadDelegate(cl, cachedAppInfo);
        if (orig != null) {
            return orig.instantiateApplication(cl, targetClassName);
        }
        return super.instantiateApplication(cl, targetClassName);
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AppComponentFactory orig = getOrLoadDelegate(cl, cachedAppInfo);
        if (orig != null) {
            return orig.instantiateActivity(cl, className, intent);
        }
        return super.instantiateActivity(cl, className, intent);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AppComponentFactory orig = getOrLoadDelegate(cl, cachedAppInfo);
        if (orig != null) {
            return orig.instantiateService(cl, className, intent);
        }
        return super.instantiateService(cl, className, intent);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AppComponentFactory orig = getOrLoadDelegate(cl, cachedAppInfo);
        if (orig != null) {
            return orig.instantiateReceiver(cl, className, intent);
        }
        return super.instantiateReceiver(cl, className, intent);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AppComponentFactory orig = getOrLoadDelegate(cl, cachedAppInfo);
        if (orig != null) {
            return orig.instantiateProvider(cl, className);
        }
        return super.instantiateProvider(cl, className);
    }

    private String getMetaValue(ApplicationInfo aInfo, String key) {
        if (aInfo == null) {
            return null;
        }
        Bundle meta = aInfo.metaData;
        if (meta != null) {
            String value = meta.getString(key);
            if (value != null) {
                return value;
            }
        }
        Map<String, String> parsed = cachedManifestMeta;
        if (parsed == null) {
            synchronized (this) {
                parsed = cachedManifestMeta;
                if (parsed == null) {
                    parsed = ProcessFilter.readManifestMetaData(aInfo.sourceDir);
                    cachedManifestMeta = parsed;
                }
            }
        }
        return parsed.get(key);
    }

    private AppComponentFactory getOrLoadDelegate(ClassLoader cl, ApplicationInfo aInfo) {
        if (processSkipped) {
            return null;
        }
        if (delegateResolved) {
            return delegate;
        }
        synchronized (this) {
            if (delegateResolved) {
                return delegate;
            }
            if (aInfo == null) {
                aInfo = NativeBridge.resolveApplicationInfoFromActivityThread();
                cachedAppInfo = aInfo;
            }
            String origName = getMetaValue(aInfo, META_ORIGINAL_FACTORY);
            if (origName != null && !origName.isEmpty() && !StubAppComponentFactory.class.getName().equals(origName)) {
                try {
                    Class<?> cls = cl.loadClass(origName);
                    delegate = (AppComponentFactory) cls.getDeclaredConstructor().newInstance();
                } catch (Exception e) {
                    throw new IllegalStateException(
                            "shield: failed to instantiate original AppComponentFactory: " + origName, e);
                }
            }
            delegateResolved = true;
            return delegate;
        }
    }
}
