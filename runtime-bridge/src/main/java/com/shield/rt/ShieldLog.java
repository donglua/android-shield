package com.shield.rt;

import android.util.Log;

/**
 * Compile-time switchable logger for the Java bridge.
 *
 * <p>Call sites guard invocations with {@code if (ShieldLog.ENABLED)} so that
 * when {@link #ENABLED} is {@code false} (Release default), {@code javac}
 * constant-folds the branch away along with all log message string literals.
 */
final class ShieldLog {
    static final boolean ENABLED = false;
    private static final String TAG = "ShieldRT";

    private ShieldLog() {}

    static void d(String msg) {
        if (ENABLED) {
            Log.d(TAG, msg);
        }
    }

    static void w(String msg) {
        if (ENABLED) {
            Log.w(TAG, msg);
        }
    }

    static void e(String msg, Throwable t) {
        if (ENABLED) {
            Log.e(TAG, msg, t);
        }
    }
}
