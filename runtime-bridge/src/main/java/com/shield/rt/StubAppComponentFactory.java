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

/**
 * API 28+ standalone shell entry point.
 *
 * <p>On API 29+, {@link #instantiateClassLoader} decrypts and mounts
 * all extracted DEX files via {@code InMemoryDexClassLoader} before any
 * application class loads. On API 28, {@link #instantiateApplication}
 * mounts and merges them before instantiating {@link StubApplication}.
 * All component callbacks are lazily delegated to the original
 * {@link AppComponentFactory} preserved in {@code meta-data}.
 */
public final class StubAppComponentFactory extends AppComponentFactory {

    static final String META_ORIGINAL_FACTORY = "com.shield.original_app_component_factory";

    private volatile ApplicationInfo cachedAppInfo;
    private volatile AppComponentFactory delegate;
    private volatile boolean delegateResolved;

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        cachedAppInfo = aInfo;
        String apkPath = aInfo != null ? aInfo.sourceDir : null;
        ClassLoader appLoader = NativeBridge.mountInMemory(apkPath, cl);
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
        if (!NativeBridge.isMounted()) {
            ApplicationInfo aInfo = cachedAppInfo != null
                    ? cachedAppInfo
                    : NativeBridge.resolveApplicationInfoFromActivityThread();
            cachedAppInfo = aInfo;
            String apkPath = aInfo != null ? aInfo.sourceDir : null;
            NativeBridge.mountAndMerge(null, apkPath, cl);
        }
        if (StubApplication.class.getName().equals(className)) {
            return super.instantiateApplication(cl, className);
        }
        AppComponentFactory orig = getOrLoadDelegate(cl, cachedAppInfo);
        if (orig != null) {
            return orig.instantiateApplication(cl, className);
        }
        return super.instantiateApplication(cl, className);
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

    private AppComponentFactory getOrLoadDelegate(ClassLoader cl, ApplicationInfo aInfo) {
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
            Bundle meta = aInfo != null ? aInfo.metaData : null;
            String origName = meta != null ? meta.getString(META_ORIGINAL_FACTORY) : null;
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
