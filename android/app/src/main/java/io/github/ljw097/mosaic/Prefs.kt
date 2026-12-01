package io.github.ljw097.mosaic

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

class Prefs(ctx: Context) {
    private val p = ctx.applicationContext.getSharedPreferences("mosaic", Context.MODE_PRIVATE)

    var acknowledged: Boolean
        get() = p.getBoolean("acknowledged", false)
        set(v) = p.edit().putBoolean("acknowledged", v).apply()

    /** "interactive" (Fast), "balanced", or "paranoid" (Maximum) */
    var profile: String
        get() = p.getString("profile", "interactive") ?: "interactive"
        set(v) = p.edit().putString("profile", v).apply()

    /** "testnet" or "demo" (a mixnet that runs entirely inside the app, for trying it without testnet nodes) */
    var mode: String
        get() = p.getString("mode", "testnet") ?: "testnet"
        set(v) = p.edit().putString("mode", v).apply()

    /** Default on: cover traffic is ~55 GB/day, so never use metered data unless the user says so. */
    var wifiOnly: Boolean
        get() = p.getBoolean("wifi_only", true)
        set(v) = p.edit().putBoolean("wifi_only", v).apply()

    /** Default off: disconnect when the user leaves the app. */
    var background: Boolean
        get() = p.getBoolean("background", false)
        set(v) = p.edit().putBoolean("background", v).apply()
}

object Net {
    /** True when the current default network does not charge for data (normally Wi-Fi or Ethernet). */
    fun isUnmetered(ctx: Context): Boolean {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return false
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
    }
}
