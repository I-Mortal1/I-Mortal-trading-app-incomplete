package com.imortal.devicetest

import android.os.Bundle
import android.os.Build
import android.content.pm.PackageManager
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.WebView
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.imortal.auth.NativeTradingWebView
import org.json.JSONObject

/** Debug device acceptance harness. No credentials, enrollment, signing or keys. */
class DeviceTestActivity : FragmentActivity() {
    private lateinit var status: TextView
    private var host: NativeTradingWebView? = null
    private var web: WebView? = null
    private var prompt: BiometricPrompt? = null
    private lateinit var content: LinearLayout
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(20, 20, 20, 20) }
        setContentView(content)
        content.addView(TextView(this).apply { text = "I-Mortal · Device test only\nNo live accounts, wallet keys or trading. Do not enter real credentials." })
        status = TextView(this)
        content.addView(status)
        content.addView(Button(this).apply { text = "Check device readiness"; setOnClickListener { readiness() } })
        content.addView(Button(this).apply { text = "Test biometric prompt"; setOnClickListener { testBiometric() } })
        content.addView(Button(this).apply { text = "Open connected UI demo"; setOnClickListener { openDemo() } })
        readiness()
    }
    private fun readiness() {
        val strong = BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        status.text = JSONObject().put("scope", "local-device-observation-not-attestation")
            .put("android_api", Build.VERSION.SDK_INT)
            .put("secure_key_api_available", Build.VERSION.SDK_INT >= 30)
            .put("strongbox_feature", Build.VERSION.SDK_INT >= 28 && packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE))
            .put("strong_biometric_ready", strong == BiometricManager.BIOMETRIC_SUCCESS)
            .put("native_attestation_verified", false).put("keys_created", false)
            .put("registration_activated", false).toString(2)
    }
    private fun testBiometric() {
        if (BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            != BiometricManager.BIOMETRIC_SUCCESS) { status.text = "Strong biometric enrollment unavailable. No fallback or account access granted."; return }
        prompt?.cancelAuthentication()
        prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                status.text = "Local biometric prompt passed. No key operation, cryptographic attestation or login performed."
            }
            override fun onAuthenticationError(code: Int, message: CharSequence) {
                status.text = "Biometric test cancelled or unavailable. No account access granted."
            }
            override fun onAuthenticationFailed() { status.text = "Biometric not recognized. No account access granted." }
        })
        prompt?.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle("I-Mortal device test")
            .setSubtitle("Local prompt test only; does not sign or unlock a wallet")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel").build())
    }
    private fun openDemo() {
        if (web != null) return
        val view = WebView(this)
        CookieManager.getInstance().setAcceptCookie(false)
        CookieManager.getInstance().setAcceptThirdPartyCookies(view, false)
        try {
            // Explicitly absent backend: every native request remains unavailable.
            host = NativeTradingWebView(view, "https://imortal-mobile-wallet-review.stable-wolf-5541.chatgpt.site")
            web = view
            content.addView(view, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        } catch (_: Exception) {
            view.destroy()
            status.text = "Secure WebView unavailable. Update Android System WebView; no security fallback is used."
        }
    }
    override fun onStop() { prompt?.cancelAuthentication(); super.onStop() }
    override fun onDestroy() {
        prompt?.cancelAuthentication(); host?.close(); web?.destroy()
        super.onDestroy()
    }
}
