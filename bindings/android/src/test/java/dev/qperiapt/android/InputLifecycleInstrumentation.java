// SPDX-License-Identifier: Apache-2.0 OR MIT
package dev.qperiapt.android;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/** Device entry point for the JNI-backed asynchronous input ownership regression. */
public final class InputLifecycleInstrumentation extends Instrumentation {
    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        try (InputStream input = getTargetContext().getAssets().open("signed-policy-vectors.json")) {
            if ((getTargetContext().getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                throw new AssertionError("device regression requires a nondebuggable APK");
            }
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int count;
            while ((count = input.read(buffer)) != -1) data.write(buffer, 0, count);
            QPeriaptSDKTest.verifyAsyncLifecycle(new String(data.toByteArray(), StandardCharsets.UTF_8));
            result.putString("lifecycle", "SDK_ANDROID_TASK_INPUT_PASS");
        } catch (Throwable failure) {
            result.putString("failure", Log.getStackTraceString(failure));
            finish(Activity.RESULT_CANCELED, result);
            return;
        }
        finish(Activity.RESULT_OK, result);
    }
}
