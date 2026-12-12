package net.piratebay.app;

import android.app.*;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

public final class TunnelService extends VpnService {
    private static final String CHANNEL = "tunnel";
    private static final int FLAGS = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
    private boolean running;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || "stop".equals(intent.getAction())) {
            stopSelf();
            return START_NOT_STICKY;
        }
        try {
            String ip = intent.getStringExtra("ip");
            String route = intent.getStringExtra("route");
            PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), FLAGS);
            PendingIntent stop = PendingIntent.getService(this, 1,
                    new Intent(this, TunnelService.class).setAction("stop"), FLAGS);
            getSystemService(NotificationManager.class).createNotificationChannel(
                    new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW));
            Notification notification = new Notification.Builder(this, CHANNEL)
                    .setSmallIcon(R.drawable.sail).setOngoing(true)
                    .setContentTitle("Пиратская бухта").setContentText("Виртуальный IP · " + ip)
                    .setContentIntent(open)
                    .addAction(new Notification.Action.Builder(null, "Отключить", stop).build()).build();
            startForeground(1, notification);
            // Route the room and limited broadcast for LAN discovery. The Go sockets use the
            // physical network, including after switching between Wi-Fi and LTE.
            Builder builder = new Builder().setSession("Пиратская бухта")
                    .setConfigureIntent(open).setMtu(1280).addAddress(ip, 16)
                    .addRoute(route, 16).addRoute("255.255.255.255", 32)
                    .addDisallowedApplication(getPackageName());
            if (android.os.Build.VERSION.SDK_INT >= 29) builder.setMetered(false);
            try (ParcelFileDescriptor adapter = builder.establish()) {
                if (adapter == null) throw new IllegalStateException();
                String error = Core.call(3, "", adapter.detachFd());
                running = error.isEmpty();
                if (!running) stopSelf();
            }
        } catch (Exception e) {
            Core.fail("Android не разрешил открыть VPN. Проверьте настройки других VPN.");
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    @Override public void onRevoke() {
        Core.fail("Android отозвал доступ к VPN");
        stopSelf();
    }
    @Override public void onDestroy() {
        if (running) Core.stop();
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }
}
