package net.piratebay.app;

import android.content.Context;
import android.os.Build;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;

final class Core {
    static { System.loadLibrary("bay"); }
    static native byte[] callNative(int mode, byte[] data, int fd);
    static String call(int mode, String data, int fd) {
        return new String(callNative(mode, data.getBytes(StandardCharsets.UTF_8), fd),
                StandardCharsets.UTF_8);
    }
    static String init(Context c) {
        try {
            JSONObject obj = new JSONObject().put("dir", c.getNoBackupFilesDir().getPath())
                    .put("name", Build.MODEL);
            return call(1, obj.toString(), -1);
        } catch (Exception e) { return "Не удалось открыть настройки"; }
    }
    static String request(String data) { return call(0, data, -1); }
    static void fail(String reason) { call(4, reason, -1); }
    static void stop() { request("{\"op\":\"stop\"}"); }
}
