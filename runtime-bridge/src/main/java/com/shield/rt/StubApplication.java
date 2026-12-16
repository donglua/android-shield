package com.shield.rt;

import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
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
 * {@code meta-data}, attaches it, and rebinds {@code LoadedApk} /
 * {@code ActivityThread} references before {@link #onCreate}.
 */
public final class StubApplication extends Application {

    static final String META_ORIGINAL_APP = "com.shield.original_application";

    private Application realApplication;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        if (!NativeBridge.isMounted()) {
            ApplicationInfo info = base.getApplicationInfo();
            String apkPath = info != null ? info.sourceDir : null;
            NativeBridge.mountAndMerge(base, apkPath, base.getClassLoader());
        }
        String origAppName = readOriginalApplicationName(base);
        if (origAppName != null && !origAppName.isEmpty()
                && !StubApplication.class.getName().equals(origAppName)) {
            try {
                Class<?> appClass = base.getClassLoader().loadClass(origAppName);
                realApplication = (Application) appClass.getDeclaredConstructor().newInstance();
                Method attach = Application.class.getDeclaredMethod("attach", Context.class);
                attach.setAccessible(true);
                attach.invoke(realApplication, base);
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
            rebindApplicationReferences(getBaseContext(), this, realApplication);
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
            // ContextImpl.setOuterContext(realApp)
            if (baseContext != null) {
                try {
                    Method setOuter = baseContext.getClass()
                            .getDeclaredMethod("setOuterContext", Context.class);
                    setOuter.setAccessible(true);
                    setOuter.invoke(baseContext, realApp);
                } catch (Exception ignored) {
                }
                // ContextImpl.mPackageInfo -> LoadedApk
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
            // ActivityThread.mInitialApplication & mAllApplications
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
                    for (int i = 0; i < allApps.size(); i++) {
                        if (allApps.get(i) == stubApp) {
                            allApps.set(i, realApp);
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }
}
