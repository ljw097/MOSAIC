package io.github.ljw097.mosaic

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.format.Formatter
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.delay
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent {
            val scheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
            MaterialTheme(colorScheme = scheme) { MainScreen() }
        }
    }
}

private val MODES = listOf(
    "testnet" to R.string.mode_testnet,
    "demo" to R.string.mode_demo,
)

private val LEVELS = listOf(
    "interactive" to R.string.level_interactive,
    "balanced" to R.string.level_balanced,
    "paranoid" to R.string.level_paranoid,
)

@Composable
private fun MainScreen() {
    val ctx = LocalContext.current
    val prefs = remember { Prefs(ctx) }
    var acknowledged by remember { mutableStateOf(prefs.acknowledged) }
    var profile by remember { mutableStateOf(prefs.profile) }
    var mode by remember { mutableStateOf(prefs.mode) }
    var wifiOnly by remember { mutableStateOf(prefs.wifiOnly) }
    var background by remember { mutableStateOf(prefs.background) }
    var status by remember { mutableStateOf(JSONObject()) }
    var tick by remember { mutableLongStateOf(0L) }
    val stopReason by MosaicService.stopReason.collectAsState()

    // Poll the native status once a second while this screen is shown.
    LaunchedEffect(Unit) {
        while (true) {
            status = runCatching { JSONObject(MosaicNative.status()) }.getOrDefault(JSONObject())
            tick++
            delay(1000)
        }
    }

    val notifPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        MosaicService.start(ctx)
    }
    fun connect() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            // The connection runs either way; the notification is what lets the user see and stop it.
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            MosaicService.start(ctx)
        }
    }

    if (!acknowledged) {
        AlertDialog(
            onDismissRequest = {},
            title = { Text(stringResource(R.string.warn_title)) },
            text = { Text(stringResource(R.string.warn_body)) },
            confirmButton = {
                Button(onClick = { prefs.acknowledged = true; acknowledged = true }) {
                    Text(stringResource(R.string.warn_ok))
                }
            },
        )
    }

    val state = status.optString("state", "stopped")
    val active = state != "stopped"

    Scaffold { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(horizontal = 20.dp, vertical = 16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text("MOSAIC", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text(
                stringResource(R.string.notice),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )

            StatusCard(status, tick)

            stopReason?.let {
                Text(stringResource(it), color = MaterialTheme.colorScheme.error)
            }

            if (active) {
                OutlinedButton(onClick = { MosaicService.stop(ctx) }, Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.disconnect))
                }
            } else {
                Button(onClick = { connect() }, Modifier.fillMaxWidth(), enabled = acknowledged) {
                    Text(stringResource(R.string.connect))
                }
            }
            val browser = if (status.isNull("browser")) "" else status.optString("browser")
            fun openBrowser(url: String) =
                ctx.startActivity(Intent(ctx, BrowserActivity::class.java).putExtra(BrowserActivity.EXTRA_URL, url))
            Button(
                onClick = { openBrowser(browser) },
                modifier = Modifier.fillMaxWidth(),
                enabled = state == "connected" && browser.isNotEmpty(),
            ) { Text(stringResource(R.string.open_browser)) }
            val site = if (status.isNull("demo_site")) "" else status.optString("demo_site")
            if (state == "connected" && browser.isNotEmpty() && site.isNotEmpty()) {
                OutlinedButton(
                    onClick = { openBrowser(browser + "view?u=" + Uri.encode(site)) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.open_demo_site)) }
            }

            Text(stringResource(R.string.network), style = MaterialTheme.typography.titleSmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MODES.forEach { (name, label) ->
                    FilterChip(
                        selected = mode == name,
                        onClick = { mode = name; prefs.mode = name },
                        label = { Text(stringResource(label)) },
                        enabled = !active,
                    )
                }
            }
            if (mode == "demo") {
                Text(stringResource(R.string.mode_demo_hint), style = MaterialTheme.typography.bodySmall)
            }

            Text(stringResource(R.string.security_level), style = MaterialTheme.typography.titleSmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                LEVELS.forEach { (name, label) ->
                    FilterChip(
                        selected = profile == name,
                        onClick = { profile = name; prefs.profile = name },
                        label = { Text(stringResource(label)) },
                        enabled = !active, // the level is fixed for a connection; disconnect to change it
                    )
                }
            }

            SettingRow(stringResource(R.string.wifi_only), null, wifiOnly) { wifiOnly = it; prefs.wifiOnly = it }
            SettingRow(
                stringResource(R.string.background),
                stringResource(R.string.background_hint),
                background,
            ) { background = it; prefs.background = it }
        }
    }
}

@Composable
private fun StatusCard(s: JSONObject, @Suppress("UNUSED_PARAMETER") tick: Long) {
    val state = s.optString("state", "stopped")
    val title = when (state) {
        "connecting" -> R.string.state_connecting
        "connected" -> R.string.state_connected
        "failed" -> R.string.state_failed
        else -> R.string.state_stopped
    }
    val ctx = LocalContext.current
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                stringResource(title),
                style = MaterialTheme.typography.titleLarge,
                color = when (state) {
                    "connected" -> MaterialTheme.colorScheme.primary
                    "failed" -> MaterialTheme.colorScheme.error
                    else -> MaterialTheme.colorScheme.onSurface
                },
            )
            if (state == "failed") FailureText(s)
            if (state == "connected") {
                Info(stringResource(R.string.nodes), s.optInt("nodes").toString())
                Info(stringResource(R.string.gateways), s.optInt("gateways").toString())
                val full = s.optInt("gateways_full")
                if (full > 0) {
                    Text(
                        stringResource(R.string.gateway_full, full),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
            if (state != "stopped") {
                val up = MosaicService.uptimeSeconds()
                Info(stringResource(R.string.uptime), "%d:%02d:%02d".format(up / 3600, up / 60 % 60, up % 60))
                Info(stringResource(R.string.data_used), Formatter.formatShortFileSize(ctx, MosaicService.bytesUsed()))
            }
        }
    }
}

@Composable
private fun FailureText(s: JSONObject) {
    when (s.optString("error_code")) {
        "no_nodes" -> {
            val f = s.optJSONObject("found")
            val layers = f?.optJSONArray("layers")
            val mixes = (0 until (layers?.length() ?: 0)).joinToString(" / ") { layers!!.optInt(it).toString() }
            Text(stringResource(R.string.fail_no_nodes))
            Text(
                stringResource(
                    R.string.fail_found,
                    f?.optInt("gateways") ?: 0,
                    mixes.ifEmpty { "0 / 0 / 0" },
                    f?.optInt("exits") ?: 0,
                ),
                style = MaterialTheme.typography.bodySmall,
            )
            Text(stringResource(R.string.fail_try_demo), style = MaterialTheme.typography.bodySmall)
        }
        "unreachable" -> {
            Text(stringResource(R.string.fail_unreachable))
            Text(s.optString("error"), style = MaterialTheme.typography.bodySmall)
        }
        else -> Text(s.optString("error"), style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun Info(label: String, value: String) {
    Row(Modifier.fillMaxWidth()) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
        Text(value, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun SettingRow(title: String, hint: String?, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            hint?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
        Spacer(Modifier.padding(4.dp))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
