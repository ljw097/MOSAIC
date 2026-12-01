package io.github.ljw097.mosaic

import android.net.Uri
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

/**
 * Shows the local MOSAIC browser server (127.0.0.1, served by the native client). That server fetches every page
 * through the mixnet and returns sanitized, script-free HTML, so this WebView never talks to the internet itself:
 * it may only load pages from that one local origin, with JavaScript, storage and file access off.
 */
class BrowserActivity : ComponentActivity() {

    companion object {
        const val EXTRA_URL = "url"
    }

    private lateinit var web: WebView

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val start = intent.getStringExtra(EXTRA_URL).orEmpty()
        val origin = Uri.parse(start).let { u ->
            if (u.scheme == "http" && u.host == "127.0.0.1" && u.port > 0) "http://127.0.0.1:${u.port}/" else null
        }
        if (origin == null) {
            Toast.makeText(this, R.string.not_connected, Toast.LENGTH_SHORT).show()
            finish()
            return
        }

        web = WebView(this)
        web.settings.apply {
            javaScriptEnabled = false
            domStorageEnabled = false
            databaseEnabled = false
            allowFileAccess = false
            allowContentAccess = false
            setGeolocationEnabled(false)
            setSupportMultipleWindows(false)
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            cacheMode = WebSettings.LOAD_NO_CACHE
            safeBrowsingEnabled = false
        }
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, false)
        web.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                if (request.url.toString().startsWith(origin)) return false
                Toast.makeText(this@BrowserActivity, R.string.blocked_link, Toast.LENGTH_SHORT).show()
                return true
            }
        }
        web.setDownloadListener { _, _, _, _, _ ->
            Toast.makeText(this, R.string.blocked_link, Toast.LENGTH_SHORT).show()
        }

        val frame = FrameLayout(this)
        frame.addView(web, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        ViewCompat.setOnApplyWindowInsetsListener(frame) { v, insets ->
            val b = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime())
            v.setPadding(b.left, b.top, b.right, b.bottom)
            WindowInsetsCompat.CONSUMED
        }
        setContentView(frame)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (web.canGoBack()) web.goBack() else finish()
            }
        })

        if (savedInstanceState == null || web.restoreState(savedInstanceState) == null) {
            web.loadUrl(start)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (::web.isInitialized) web.saveState(outState)
    }

    override fun onDestroy() {
        if (::web.isInitialized) {
            web.clearHistory()
            web.clearCache(true)
            web.destroy()
        }
        if (isFinishing) CookieManager.getInstance().removeAllCookies(null)
        super.onDestroy()
    }
}
