package com.shield.rt;

import android.app.Application;
import android.content.ComponentCallbacks;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.os.Bundle;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

/**
 * API 24-27 fallback entry point (and API 28+ pass-through).
 *
 * <p>If {@link StubAppComponentFactory} has not already mounted the
 * extracted DEXes (i.e. on API 24-27), {@link #attachBaseContext}
 * decrypts and mounts them via {@link NativeBridge#mountAndMerge}.
 * It then instantiates the original {@link Application} from
 * {@code meta-data}, attaches it, and rebinds {@code ContextImpl} /
 * {@code LoadedApk} / {@code ActivityThread} references before
 * {@link #onCreate}, following {@code TinkerApplication} patterns.
 */
public final class StubApplication extends Application {

    static final String META_ORIGINAL_APP = "com.shield.original_application";

    private Application realApplication;
    private boolean referencesRebound;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        ApplicationInfo info = base.getApplicationInfo();
        String skipCsv = ProcessFilter.readMetaValue(base, info, ProcessFilter.META_SKIP_PROCESSES);
        if (ProcessFilter.shouldSkipProcess(info, skipCsv)) {
            return;
        }
        ClassLoader activeLoader = base.getClassLoader();
        if (!NativeBridge.isMounted()) {
            String apkPath = info != null ? info.sourceDir : null;
            if (ShieldLog.ENABLED) {
                ShieldLog.d("StubApplication: mounting fallback loader");
            }
            activeLoader = NativeBridge.mountAndMerge(base, apkPath, activeLoader);
        }
        String origAppName = readOriginalApplicationName(base);
        if (origAppName != null && !origAppName.isEmpty()
                && !StubApplication.class.getName().equals(origAppName)) {
            try {
                Class<?> appClass = activeLoader.loadClass(origAppName);
                realApplication = (Application) appClass.getDeclaredConstructor().newInstance();
                Method attach = Application.class.getDeclaredMethod("attach", Context.class);
                attach.setAccessible(true);
                attach.invoke(realApplication, base);
                // Rebind immediately so ContentProviders (e.g. androidx.startup)
                // running before onCreate() see the real Application.
                rebindApplicationReferences(base, this, realApplication);
                referencesRebound = true;
            } catch (Exception e) {
                throw new IllegalStateException(
                        "shield: failed to instantiate/attach original Application: " + origAppName, e);
            }
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        if (realApplication != null) {
            if (!referencesRebound) {
                rebindApplicationReferences(getBaseContext(), this, realApplication);
                referencesRebound = true;
            }
            realApplication.onCreate();
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (realApplication != null) {
            realApplication.onConfigurationChanged(newConfig);
        }
    }

    @Override
    public void onLowMemory() {
        super.onLowMemory();
        if (realApplication != null) {
            realApplication.onLowMemory();
        }
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (realApplication != null) {
            realApplication.onTrimMemory(level);
        }
    }

    @Override
    public void onTerminate() {
        super.onTerminate();
        if (realApplication != null) {
            realApplication.onTerminate();
        }
    }

    @Override
    public Context getApplicationContext() {
        return realApplication != null ? realApplication : super.getApplicationContext();
    }

    @Override
    public Context getBaseContext() {
        return realApplication != null ? realApplication.getBaseContext() : super.getBaseContext();
    }

    @Override
    public AssetManager getAssets() {
        return realApplication != null ? realApplication.getAssets() : super.getAssets();
    }

    @Override
    public Resources getResources() {
        return realApplication != null ? realApplication.getResources() : super.getResources();
    }

    @Override
    public String getPackageName() {
        return realApplication != null ? realApplication.getPackageName() : super.getPackageName();
    }

    @Override
    public ClassLoader getClassLoader() {
        return realApplication != null ? realApplication.getClassLoader() : super.getClassLoader();
    }

    @Override
    public void registerComponentCallbacks(ComponentCallbacks callback) {
        if (realApplication != null) {
            realApplication.registerComponentCallbacks(callback);
        } else {
            super.registerComponentCallbacks(callback);
        }
    }

    @Override
    public void unregisterComponentCallbacks(ComponentCallbacks callback) {
        if (realApplication != null) {
            realApplication.unregisterComponentCallbacks(callback);
        } else {
            super.unregisterComponentCallbacks(callback);
        }
    }

    @Override
    public void registerActivityLifecycleCallbacks(ActivityLifecycleCallbacks callback) {
        if (realApplication != null) {
            realApplication.registerActivityLifecycleCallbacks(callback);
        } else {
            super.registerActivityLifecycleCallbacks(callback);
        }
    }

    @Override
    public void unregisterActivityLifecycleCallbacks(ActivityLifecycleCallbacks callback) {
        if (realApplication != null) {
            realApplication.unregisterActivityLifecycleCallbacks(callback);
        } else {
            super.unregisterActivityLifecycleCallbacks(callback);
        }
    }

    private static String readOriginalApplicationName(Context base) {
        ApplicationInfo info = base.getApplicationInfo();
        Bundle meta = info != null ? info.metaData : null;
        if (meta == null) {
            try {
                ApplicationInfo full = base.getPackageManager().getApplicationInfo(
                        base.getPackageName(), PackageManager.GET_META_DATA);
                meta = full.metaData;
            } catch (Exception ignored) {
                return null;
            }
        }
        return meta != null ? meta.getString(META_ORIGINAL_APP) : null;
    }

    @SuppressWarnings("unchecked")
    private static void rebindApplicationReferences(
            Context baseContext, Application stubApp, Application realApp) {
        try {
            // 1. ContextImpl.setOuterContext(realApp) (fallback to mOuterContext field)
            if (baseContext != null) {
                boolean outerSet = false;
                try {
                    Method setOuter = baseContext.getClass()
                            .getDeclaredMethod("setOuterContext", Context.class);
                    setOuter.setAccessible(true);
                    setOuter.invoke(baseContext, realApp);
                    outerSet = true;
                } catch (Exception ignored) {
                }
                if (!outerSet) {
                    try {
                        Field outerField = baseContext.getClass().getDeclaredField("mOuterContext");
                        outerField.setAccessible(true);
                        outerField.set(baseContext, realApp);
                    } catch (Exception ignored) {
                    }
                }
                // 2. ContextImpl.mPackageInfo -> LoadedApk.mApplication
                try {
                    Field pkgInfoField = baseContext.getClass().getDeclaredField("mPackageInfo");
                    pkgInfoField.setAccessible(true);
                    Object loadedApk = pkgInfoField.get(baseContext);
                    if (loadedApk != null) {
                        Field appField = loadedApk.getClass().getDeclaredField("mApplication");
                        appField.setAccessible(true);
                        appField.set(loadedApk, realApp);
                    }
                } catch (Exception ignored) {
                }
            }
            // 3. ActivityThread.mInitialApplication & mAllApplications (deduped)
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Object at = atClass.getMethod("currentActivityThread").invoke(null);
            if (at != null) {
                Field initAppField = atClass.getDeclaredField("mInitialApplication");
                initAppField.setAccessible(true);
                if (initAppField.get(at) == stubApp) {
                    initAppField.set(at, realApp);
                }
                Field allAppsField = atClass.getDeclaredField("mAllApplications");
                allAppsField.setAccessible(true);
                Object allAppsObj = allAppsField.get(at);
                if (allAppsObj instanceof List<?>) {
                    List<Application> allApps = (List<Application>) allAppsObj;
                    boolean hasReal = false;
                    for (Application app : allApps) {
                        if (app == realApp) {
                            hasReal = true;
                            break;
                        }
                    }
                    for (int i = allApps.size() - 1; i >= 0; i--) {
                        if (allApps.get(i) == stubApp) {
                            if (hasReal) {
                                allApps.remove(i);
                            } else {
                                allApps.set(i, realApp);
                                hasReal = true;
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }
}
