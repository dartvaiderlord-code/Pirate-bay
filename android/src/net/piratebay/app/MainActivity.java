package net.piratebay.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.*;
import android.graphics.Color;
import android.net.VpnService;
import android.os.*;
import android.webkit.*;
import android.widget.FrameLayout;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private WebView web;
    private static final int VPN = 10;
    private String ip, route;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        String error = Core.init(this);
        if (!error.isEmpty()) {
            new AlertDialog.Builder(this).setMessage(error)
                .setPositiveButton("Закрыть", (dialog, which) -> finish()).show();
            return;
        }
        if (saved != null) {
            ip = saved.getString("ip");
            route = saved.getString("route");
        }
        int background = Color.rgb(9, 17, 28);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(background);
        if (Build.VERSION.SDK_INT >= 35) {
            root.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets safe = insets.getInsets(android.view.WindowInsets.Type.systemBars()
                    | android.view.WindowInsets.Type.ime() | android.view.WindowInsets.Type.displayCutout());
                v.setPadding(safe.left, safe.top, safe.right, safe.bottom);
                return android.view.WindowInsets.CONSUMED;
            });
        }
        web = new WebView(this);
        web.setBackgroundColor(background);
        root.addView(web);
        setContentView(root);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setBlockNetworkLoads(true);
        settings.setSaveFormData(false);
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                return true;
            }
        });
        web.addJavascriptInterface(new Bridge(), "AndroidBay");
        web.loadDataWithBaseURL("https://app.invalid/", Core.call(2, "", -1), "text/html", "UTF-8", null);
    }

    public final class Bridge {
        @JavascriptInterface public String request(String raw) {
            try {
                JSONObject input = new JSONObject(raw);
                String op = input.getString("op");
                if (op.equals("copy")) {
                    ClipboardManager clipboard = getSystemService(ClipboardManager.class);
                    ClipData clip = ClipData.newPlainText("Пиратская бухта", input.getString("value"));
                    PersistableBundle extra = new PersistableBundle();
                    extra.putBoolean("android.content.extra.IS_SENSITIVE", true);
                    clip.getDescription().setExtras(extra);
                    clipboard.setPrimaryClip(clip);
                    return "{}";
                }
                if (op.equals("share")) {
                    Intent send = new Intent(Intent.ACTION_SEND).setType("text/plain")
                            .putExtra(Intent.EXTRA_TEXT, input.getString("value"));
                    runOnUiThread(() -> startActivity(Intent.createChooser(send, "Пригласить в сеть")));
                    return "{}";
                }
                String response = Core.request(raw);
                JSONObject result = new JSONObject(response);
                if (op.equals("connect") && result.optBoolean("pending")) {
                    runOnUiThread(() -> prepareTunnel(result));
                }
                if (op.equals("stop")) {
                    stopService(new Intent(MainActivity.this, TunnelService.class));
                }
                return response;
            } catch (Exception e) {
                return "{\"error\":\"Не удалось выполнить действие\"}";
            }
        }
    }

    private void prepareTunnel(JSONObject plan) {
        try {
            ip = plan.getString("value");
            route = plan.getString("route");
            Intent permission = VpnService.prepare(this);
            if (permission != null) startActivityForResult(permission, VPN);
            else launchTunnel();
        } catch (Exception e) { Core.fail("Не удалось запросить доступ к VPN"); }
    }
    private void launchTunnel() {
        try {
            startForegroundService(new Intent(this, TunnelService.class)
                    .putExtra("ip", ip).putExtra("route", route));
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 11);
            }
        } catch (Exception e) { Core.fail("Не удалось запустить службу VPN"); }
    }
    @Override protected void onSaveInstanceState(Bundle b) {
        b.putString("ip", ip);
        b.putString("route", route);
        super.onSaveInstanceState(b);
    }
    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != VPN) return;
        if (result == RESULT_OK) launchTunnel();
        else Core.fail("Доступ к VPN не предоставлен");
    }
    @Override public void onBackPressed() {
        if (web == null) { finish(); return; }
        web.evaluateJavascript("window.closePanel && closePanel()", result -> {
            if (!"true".equals(result)) moveTaskToBack(true);
        });
    }
    @Override protected void onDestroy() {
        if (web != null) {
            web.removeJavascriptInterface("AndroidBay");
            web.destroy();
        }
        super.onDestroy();
    }
}
