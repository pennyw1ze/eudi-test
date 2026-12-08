package dev.eudi.wscd;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import android.util.Log;

/**
 * Runs the WSCD server in the app's own process, so its keys live in this app's keystore
 * namespace:
 *
 * adb shell am instrument -w -e port 4501 dev.eudi.wscd/dev.eudi.wscd.WscdInstrumentation
 *
 * The call returns when the host sends {"op":"quit"} (or the app is force-stopped).
 */
public class WscdInstrumentation extends Instrumentation {
    private int port = 4501;

    @Override
    public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        if (arguments != null && arguments.getString("port") != null) {
            port = Integer.parseInt(arguments.getString("port"));
        }
        start();
    }

    @Override
    public void onStart() {
        Bundle result = new Bundle();
        int code = Activity.RESULT_OK;
        String text;
        try {
            text = new WscdServer(getTargetContext(), port).serve();
        } catch (Throwable t) {
            text = "FATAL\n" + Log.getStackTraceString(t);
            Log.e(WscdServer.TAG, text);
            code = Activity.RESULT_CANCELED;
        }
        result.putString(REPORT_KEY_STREAMRESULT, text);
        finish(code, result);
    }
}
