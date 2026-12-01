package io.github.ljw097.mosaic

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.os.Build
import android.os.IBinder
import android.os.Process
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.Locale

/**
 * Foreground service that owns the native MOSAIC client. Android only lets a long-running network client live in a
 * foreground service (with a visible notification). Stopping the service stops the client and all cover traffic.
 */
class MosaicService : Service() {

    companion object {
        private const val CHANNEL = "connection"
        private const val NOTIF_ID = 1
        private const val ACTION_STOP = "io.github.ljw097.mosaic.STOP"

        @Volatile
        var running = false
            private set

        /** Why the service stopped on its own (a string resource id), shown on the main screen. */
        val stopReason = MutableStateFlow<Int?>(null)

        private var baselineBytes = 0L
        private var startedAt = 0L

        fun start(ctx: Context) {
            stopReason.value = null
            ContextCompat.startForegroundService(ctx, Intent(ctx, MosaicService::class.java))
        }

        fun stop(ctx: Context) {
            MosaicNative.stop()
            ctx.stopService(Intent(ctx, MosaicService::class.java))
        }

        /** Bytes this app sent and received since connecting (all of it is MOSAIC traffic). */
        fun bytesUsed(): Long {
            if (!running) return 0
            val now = TrafficStats.getUidRxBytes(Process.myUid()) + TrafficStats.getUidTxBytes(Process.myUid())
            return (now - baselineBytes).coerceAtLeast(0)
        }

        fun uptimeSeconds(): Long = if (running) (SystemClock.elapsedRealtime() - startedAt) / 1000 else 0
    }

    private var callback: ConnectivityManager.NetworkCallback? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Must be called promptly after startForegroundService, even if we stop right away.
        goForeground()
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (running) return START_NOT_STICKY
        val prefs = Prefs(this)
        val demo = prefs.mode == "demo"
        // The in-app demo network only uses 127.0.0.1, so it never costs mobile data.
        if (!demo && prefs.wifiOnly && !Net.isUnmetered(this)) {
            stopReason.value = R.string.no_unmetered
            stopSelf()
            return START_NOT_STICKY
        }
        val err = MosaicNative.start(prefs.profile, Locale.getDefault().language, prefs.mode)
        if (err.isNotEmpty()) {
            stopSelf()
            return START_NOT_STICKY
        }
        baselineBytes = TrafficStats.getUidRxBytes(Process.myUid()) + TrafficStats.getUidTxBytes(Process.myUid())
        startedAt = SystemClock.elapsedRealtime()
        running = true
        if (!demo) watchNetwork(prefs)
        // Not sticky: if Android kills the process, do not silently restart cover traffic in the background.
        return START_NOT_STICKY
    }

    private fun watchNetwork(prefs: Prefs) {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (prefs.wifiOnly && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) {
                    stopReason.value = R.string.stopped_metered
                    MosaicNative.stop()
                    stopSelf()
                }
            }
        }
        cm.registerDefaultNetworkCallback(cb)
        callback = cb
    }

    private fun goForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW)
        )
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, MosaicService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val n: Notification = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_mosaic)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setContentIntent(open)
            .addAction(0, getString(R.string.disconnect), stop)
            .setOngoing(true)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, NOTIF_ID, n, type)
    }

    override fun onDestroy() {
        callback?.let { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(it) }
        callback = null
        MosaicNative.stop()
        running = false
        super.onDestroy()
    }
}
