package com.imortal.auth

import android.os.CancellationSignal
import android.annotation.SuppressLint
import android.net.Uri
import android.webkit.SslErrorHandler
import android.net.http.SslError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import org.json.JSONObject
import org.json.JSONArray
import java.util.UUID

// I_Mortal raw boundary: check decoded names before JSONObject normalization.
internal object NativeJsonBoundary {
    fun isWireId(value: String): Boolean = value.length == 36 && try {
        UUID.fromString(value).toString() == value.lowercase(java.util.Locale.ROOT)
    } catch (_: IllegalArgumentException) { false }
    fun signingValuesAllowed(method: String, payload: JSONObject?): Boolean {
        val field = when(method) {
            "chat-transaction-prepare" -> "intent"
            "chat-transaction-execute" -> "requestId"
            "agent-start" -> "connectionId"
            "chat-agent-start" -> "selection"
            else -> return true
        }
        if(payload == null || payload.length() != 1 || !payload.has(field)) return false
        val value = payload.opt(field)
        if(field == "selection") {
            val fields=setOf("action","exchangeId","network","mode","tradeExpiry","market","limits")
            if(value !is JSONObject || value.keys().asSequence().toSet()!=fields || !fields.filter { it!="limits" }.all { val item=value.opt(it); item is String && item.length in 1..2048 }) return false
            val market=value.getString("market")
            if(value.opt("action")!="start" || value.opt("mode") !in setOf("paper","live") || value.opt("tradeExpiry") !in setOf("1h","2h","4h","8h","12h","1d","3d","1w","2w","1mo","2mo","3mo","6mo") ||
                !Regex("[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}").matches(market) || market.substringBefore('/')==market.substringAfter('/')) return false
            val l=value.opt("limits") as? JSONObject ?: return false
            val keys=l.keys().asSequence().toSet()
            fun number(k:String,pattern:String):Boolean { val n=l.opt(k); return n is String && Regex(pattern).matches(n) }
            if(l.has("maxInputUnits")) {
                val bps=l.opt("maxSlippageBps")
                return keys==setOf("maxInputUnits","maxTotalInputUnits","maxSlippageBps") && number("maxInputUnits","[1-9][0-9]{0,77}") && number("maxTotalInputUnits","[1-9][0-9]{0,77}") &&
                    l.getString("maxTotalInputUnits").padStart(78,'0')>=l.getString("maxInputUnits").padStart(78,'0') && bps is Number && bps.toDouble().isFinite() && bps.toDouble() in 0.0..10000.0 && bps.toDouble()==bps.toInt().toDouble()
            }
            fun scaled(k:String):String { val p=l.getString(k).split('.'); return p[0].padStart(24,'0')+p.getOrElse(1){""}.padEnd(18,'0') }
            return keys.containsAll(setOf("maxNotional","maxTotalNotional")) && keys.all { it in setOf("maxNotional","maxTotalNotional","maxAmount") && number(it,"(?:0|[1-9][0-9]{0,23})(?:\\.[0-9]{1,18})?") && Regex("[1-9]").containsMatchIn(l.getString(it)) } && scaled("maxTotalNotional")>=scaled("maxNotional")
        }
        if(field == "intent") {
            if(value !is JSONObject) return false
            val action = value.opt("action")
            if(action !is String || action !in setOf("swap", "sell", "send", "buy")) return false
            if(value.has("amount")) {
                val amount = value.opt("amount")
                if(amount !is String || !Regex("(?:0|[1-9][0-9]{0,23})(?:\\.[0-9]{1,18})?").matches(amount) || !Regex("[1-9]").containsMatchIn(amount)) return false
            }
            return value.keys().asSequence().all { key ->
                val item = value.opt(key)
                key in setOf("action", "network", "asset", "amount", "recipient", "outputAsset", "exchangeId") && item is String && item.length in 1..2048
            }
        }
        return value is String && isWireId(value)
    }
    fun parse(raw: String, limit: Int): JSONObject {
        require(limit in 1..262000 && raw.length <= limit && raw.toByteArray(Charsets.UTF_8).size <= limit) { "INVALID_NATIVE_REQUEST" }
        android.util.JsonReader(java.io.StringReader(raw)).use { reader ->
            reader.isLenient = false
            val names = java.util.ArrayDeque<MutableSet<String>>()
            var tokens = 0
            while (reader.peek() != android.util.JsonToken.END_DOCUMENT) {
                require(++tokens <= 40000) { "INVALID_NATIVE_REQUEST" }
                when (reader.peek()) {
                    android.util.JsonToken.BEGIN_OBJECT -> {
                        require(names.size < 64) { "INVALID_NATIVE_REQUEST" }
                        names.addLast(HashSet()); reader.beginObject()
                    }
                    android.util.JsonToken.BEGIN_ARRAY -> {
                        require(names.size < 64) { "INVALID_NATIVE_REQUEST" }
                        names.addLast(HashSet()); reader.beginArray()
                    }
                    android.util.JsonToken.END_OBJECT -> { reader.endObject(); names.removeLast() }
                    android.util.JsonToken.END_ARRAY -> { reader.endArray(); names.removeLast() }
                    android.util.JsonToken.NAME -> require(names.peekLast()?.add(reader.nextName()) == true) { "INVALID_NATIVE_REQUEST" }
                    android.util.JsonToken.STRING -> reader.nextString()
                    android.util.JsonToken.NUMBER -> require(reader.nextString().toDouble().isFinite()) { "INVALID_NATIVE_REQUEST" }
                    android.util.JsonToken.BOOLEAN -> reader.nextBoolean()
                    android.util.JsonToken.NULL -> reader.nextNull()
                    else -> error("INVALID_NATIVE_REQUEST")
                }
            }
            require(names.isEmpty()) { "INVALID_NATIVE_REQUEST" }
        }
        return JSONObject(raw)
    }
}

/** Implement inside the app using an authenticated session, verified Keystore
 * enrollment and bounded CEX/DEX permissions. No downloaded desktop executables.
 * Callback must complete once and never include secrets in its response.
 * Honor cancellation before/after every protected operation; cancellation cannot
 * undo a trade or signature already committed. No automatic write retry.
 * I_Mortal publication requires current account/device/revocation and release
 * acceptance in the protected backend; WebView generations are not that proof. */
fun interface NativeTradingBackend {
    fun handle(request: String, sourceOrigin: String, cancellation: CancellationSignal, complete: (String?) -> Unit)
}

/** No generic-handler fallback for signing. Implement inside the verified native
 * composition, using manual gateway vs dedicated 1claw agent authority. */
interface NativeSigningBackend : NativeTradingBackend {
    fun handleSigning(request: String, sourceOrigin: String, route: NativeSigningRoute,
                      cancellation: CancellationSignal, complete: (String?) -> Unit)
}

@androidx.annotation.UiThread
@SuppressLint("SetJavaScriptEnabled")
class NativeTradingWebView(private val view: WebView, walletUrl: String,
                           private val backend: NativeTradingBackend? = null) {
    private val wallet = java.net.URI(walletUrl)
    private val allowedOrigin = requireNotNull(origin(wallet)) { "Fixed HTTPS wallet URL required" }
    private var generation = 0L
    private var busy = false
    private var closed = false
    private var failed = false
    private var interrupt: (() -> Unit)? = null
    private fun cancelPending() {
        val cancel = interrupt
        interrupt = null
        cancel?.invoke()
    }
    private fun canReply(started: Long): Boolean =
        !closed && started == generation && trusted(Uri.parse(view.url ?: ""))
    private val methods = setOf("transaction-history", "bankr-credits-history", "bankr-credits-status", "bankr-credits-review", "bankr-credits-pay", "bankr-club-checkout-prepare", "bankr-club-checkout-fund", "bankr-club-checkout-status", "bankr-club-checkout-review", "bankr-club-checkout-pay", "bankr-club-checkout-cancel", "bankr-club-checkout-history", "bankr-club-status", "bankr-club-quote", "inference-account-status", "inference-account-connect", "inference-account-create", "inference-account-disconnect", "bankr-account-begin", "bankr-account-verify", "bankr-account-resume", "bankr-account-status", "bankr-account-cancel", "bankr-chat-clear", "chat-agent-start", "chat-transaction-prepare", "chat-transaction-execute", "bankr-status", "bankr-chat", "agent-start", "agent-stop", "cex-link-existing", "cex-link-status", "agent-stoppable-connections", "agent-trade-performance", "paper-quote", "enroll", "connect", "paper-order", "status", "disconnect", "revoke", "onboard")
    private fun dispatchBackend(raw: String, source: String, cancellation: CancellationSignal, complete: (String?) -> Unit) {
        val target = backend ?: throw IllegalStateException("NATIVE_HOST_INTEGRATION_REQUIRED")
        val route = NativeSigningRoutePolicy.route(NativeJsonBoundary.parse(raw, 32768).getString("method"))
        if (route != null) {
            val signing = target as? NativeSigningBackend ?: throw IllegalStateException("NATIVE_HOST_INTEGRATION_REQUIRED")
            signing.handleSigning(raw, source, route, cancellation, complete)
        } else target.handle(raw, source, cancellation, complete)
    }
    private fun origin(uri: java.net.URI): String? {
        val host = uri.host?.lowercase(java.util.Locale.ROOT) ?: return null
        if (uri.scheme != "https" || uri.rawUserInfo != null || (uri.port != -1 && uri.port !in 1..65535)) return null
        val authorityHost = if (':' in host && !host.startsWith("[")) "[$host]" else host
        val port = if (uri.port == -1 || uri.port == 443) "" else ":${uri.port}"
        return "https://$authorityHost$port"
    }
    private fun trusted(uri: Uri): Boolean = try {
        origin(java.net.URI(uri.toString())) == allowedOrigin
    } catch (_: java.net.URISyntaxException) {
        false
    }

    init {
        check(android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) { "Native UI thread required" }
        require(wallet.rawQuery == null && wallet.rawFragment == null) { "Fixed HTTPS wallet URL required" }
        check(WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) { "Secure WebView messaging unavailable" }
        view.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
        }
        view.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                if (closed || !request.isForMainFrame) return true
                generation++
                cancelPending()
                return closed || !trusted(request.url)
            }
            override fun onPageStarted(view: WebView, url: String, favicon: android.graphics.Bitmap?) {
                generation++
                cancelPending()
                if (closed || !trusted(Uri.parse(url))) view.stopLoading()
            }
            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) { handler.cancel() }
        }
        WebViewCompat.addWebMessageListener(view, "imortalTrading", setOf(allowedOrigin)) { _, message, source, mainFrame, reply ->
            if (closed || !mainFrame || !trusted(source) || !trusted(Uri.parse(view.url ?: ""))) return@addWebMessageListener
            val raw = message.data ?: return@addWebMessageListener
            if (raw.length > 32768 || raw.toByteArray(Charsets.UTF_8).size > 32768) return@addWebMessageListener
            try {
                val request = NativeJsonBoundary.parse(raw, 32768)
                if (request.opt("channel") !is String || request.opt("id") !is String || request.opt("method") !is String ||
                    request.has("payload") && request.opt("payload") !is JSONObject) return@addWebMessageListener
                if (request.keys().asSequence().any { it !in setOf("channel", "id", "method", "payload") } ||
                    request.optString("channel") != "imortal.trading.v1" || request.optString("method") !in methods) return@addWebMessageListener
                val id = request.getString("id")
                if (!NativeJsonBoundary.isWireId(id)) return@addWebMessageListener
                fun failure(code: String) = JSONObject().put("channel", "imortal.trading.v1").put("id", id).put("ok", false).put("error", code).toString()
                val method = request.getString("method")
                val payload = request.optJSONObject("payload")
                if (!NativeJsonBoundary.signingValuesAllowed(method, payload)) {
                    reply.postMessage(failure("SIGNING_ROUTE_REQUIRED")); return@addWebMessageListener
                }
                val intent = payload?.optJSONObject("intent")
                if (!NativeSigningRoutePolicy.allows(method, payload?.keys()?.asSequence()?.toSet(), intent?.keys()?.asSequence()?.toSet(), intent?.optString("action"))) {
                    reply.postMessage(failure("SIGNING_ROUTE_REQUIRED")); return@addWebMessageListener
                }
                if (NativeSigningRoutePolicy.route(method) != null && backend !is NativeSigningBackend) {
                    reply.postMessage(failure("NATIVE_HOST_INTEGRATION_REQUIRED")); return@addWebMessageListener
                }
                if (busy) { reply.postMessage(failure("ONBOARDING_ALREADY_ACTIVE")); return@addWebMessageListener }
                if (failed || backend == null) { reply.postMessage(failure("NATIVE_HOST_INTEGRATION_REQUIRED")); return@addWebMessageListener }
                busy = true
                val started = generation
                val completed = java.util.concurrent.atomic.AtomicBoolean(false)
                val cancellation = CancellationSignal()
                val timeout = Runnable {
                    if (completed.compareAndSet(false, true)) {
                        busy = false
                        failed = true
                        interrupt = null
                        try { cancellation.cancel() } catch (_: Exception) { /* Remain failed. */ }
                        if (canReply(started)) reply.postMessage(failure("NATIVE_HOST_INTEGRATION_REQUIRED"))
                    }
                }
                interrupt = {
                    if (completed.compareAndSet(false, true)) {
                        busy = false; failed = true
                        view.removeCallbacks(timeout)
                        try { cancellation.cancel() } catch (_: Exception) { /* Remain failed. */ }
                    }
                }
                if (!view.postDelayed(timeout, 110000)) { timeout.run(); return@addWebMessageListener }
                try {
                    dispatchBackend(raw, allowedOrigin, cancellation) { response ->
                        view.post {
                            if (!completed.compareAndSet(false, true)) return@post
                            view.removeCallbacks(timeout)
                            busy = false
                            interrupt = null
                            if (cancellation.isCanceled || !canReply(started)) return@post
                            var publicResponse: String? = null
                            val valid = try {
                                response != null && response.length <= 262000 && response.toByteArray(Charsets.UTF_8).size <= 262000 &&
                                NativeReplyPolicy.parse(response).let { NativeReplyPolicy.requireEnvelope(it, id); NativeReplyPolicy.requireResult(it, method); publicResponse = it.toString(); true }
                            } catch (_: Exception) { false }
                            if (!valid) failed = true
                            reply.postMessage(if (valid) publicResponse!! else failure("NATIVE_HOST_INTEGRATION_REQUIRED"))
                        }
                    }
                } catch (_: Exception) { timeout.run() }
            } catch (_: Exception) { /* Ignore malformed requests; never render raw errors. */ }
        }
        view.setDownloadListener { _, _, _, _, _ -> /* No downloads through this host. */ }
        view.loadUrl(walletUrl)
    }
    fun close() {
        check(android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) { "Native UI thread required" }
        if (closed) return
        closed = true
        cancelPending()
        generation++
        view.stopLoading()
        WebViewCompat.removeWebMessageListener(view, "imortalTrading")
    }
}

// Plain parsed wire data only. No key export or arbitrary-secret inference.
internal object NativeReplyPolicy {
    fun requireResult(reply: JSONObject, method: String) {
        if(method !in setOf("enroll", "status") || reply.opt("ok") == false) return
        val result = reply.opt("result")
        fun text(value: Any?, max: Int) = value is String && value.length in 1..max
        fun time(value: Any?): Boolean {
            if(value !is Number) return false
            val number = value.toDouble()
            return number > 0 && number <= 9007199254740991.0 && number == kotlin.math.floor(number)
        }
        fun known(value: JSONObject, required: Set<String>, optional: Set<String> = emptySet()) = required.all { value.has(it) } && value.keys().asSequence().all { it in required || it in optional }
        fun expiry(value: Any?) = value === JSONObject.NULL || value is String && value in setOf("1h","2h","4h","8h","12h","1d","3d","1w","2w","1mo","2mo","3mo","6mo")
        if(method == "enroll") {
            require(result is JSONObject) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
            require(known(result, setOf("ownerDeviceId","deviceAuthenticated","paperReady","liveEnrollmentReady","liveAuthorized","expiresAt")) &&
                text(result.opt("ownerDeviceId"),256) && Regex("[A-Za-z0-9_.:@+-]+").matches(result.getString("ownerDeviceId")) &&
                setOf("deviceAuthenticated","paperReady","liveEnrollmentReady").all { result.opt(it) is Boolean } && result.opt("liveAuthorized") == false && time(result.opt("expiresAt"))) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
            return
        }
        require(result is JSONArray && result.length() <= 100) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
        for(index in 0 until result.length()) {
            val row = result.opt(index)
            require(row is JSONObject) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
            if(row.has("tradingAuthorized") || row.has("appLoginAllowed")) {
                require(known(row,setOf("connectionId","exchangeId","mode","expiresAt","connected","tradingAuthorized","appLoginAllowed")) && row.opt("tradingAuthorized") == true && row.opt("appLoginAllowed") == false) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
            } else {
                require(known(row,setOf("connectionId","exchangeId","network","tradeExpiry","mode","expiresAt","connected"),setOf("market")) && text(row.opt("network"),128) &&
                    expiry(row.opt("tradeExpiry")) &&
                    (!row.has("market") || text(row.opt("market"),161))) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
            }
            require(row.opt("connectionId") is String && NativeJsonBoundary.isWireId(row.getString("connectionId")) && text(row.opt("exchangeId"),40) &&
                (row.opt("mode") == "paper" || row.opt("mode") == "live") && time(row.opt("expiresAt")) && row.opt("connected") is Boolean && !(row.opt("mode") == "paper" && row.opt("connected") == true)) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
        }
    }
    // I_Mortal public error catalog BEGIN
    private val publicErrorCodes = setOf(
        "ACCOUNT_CONTEXT_CHANGED",
        "AGENT_RUNTIME_NOT_CONFIGURED",
        "AGENT_SESSION_BIOMETRIC_REQUIRED",
        "AGENT_START_UNCONFIRMED",
        "AUTHENTICATED_NATIVE_SESSION_REQUIRED",
        "BANKR_ACCOUNT_CONSENT_REQUIRED",
        "BANKR_ACCOUNT_FLOW_EXPIRED",
        "BANKR_ACCOUNT_RATE_LIMITED",
        "BANKR_ACCOUNT_RECONCILIATION_REQUIRED",
        "BANKR_ACCOUNT_UNAVAILABLE",
        "BANKR_ACCOUNT_UNCERTAIN",
        "BANKR_CLUB_ALREADY_MEMBER",
        "BANKR_CLUB_CHAIN_UNAVAILABLE",
        "BANKR_CLUB_CHECKOUT_ACTIVE",
        "BANKR_CLUB_CHECKOUT_NOT_FOUND",
        "BANKR_CLUB_CONSENT_REQUIRED",
        "BANKR_CLUB_EMBEDDED_BALANCE_PRESENT",
        "BANKR_CLUB_FUNDING_REQUIRED",
        "BANKR_CLUB_FUNDING_UNVERIFIED",
        "BANKR_CLUB_INVALID_REQUEST",
        "BANKR_CLUB_PAYMENT_UNCERTAIN",
        "BANKR_CLUB_PRICE_INCREASED",
        "BANKR_CLUB_REVIEW_EXPIRED",
        "BANKR_CLUB_UNAVAILABLE",
        "BANKR_CLUB_UNVERIFIED_QUOTE",
        "BANKR_CONFIGURATION_REQUIRED",
        "BANKR_CREDITS_REQUIRED",
        "BANKR_CREDITS_UNAVAILABLE",
        "BANKR_CREDIT_CONSENT_REQUIRED",
        "BANKR_CREDIT_INVALID_REQUEST",
        "BANKR_CREDIT_REVIEW_EXPIRED",
        "BANKR_CREDIT_TOPUP_ACTIVE",
        "BANKR_CREDIT_TOPUP_NOT_CONFIGURED",
        "BANKR_CREDIT_TOPUP_REJECTED",
        "BANKR_CREDIT_TOPUP_UNCERTAIN",
        "BANKR_EMAIL_VERIFICATION_FAILED",
        "BANKR_MFA_REQUIRED",
        "BANKR_UNAVAILABLE",
        "CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
        "CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED",
        "CEX_BROKER_OUTCOME_UNCERTAIN",
        "CEX_BROKER_PROGRAM_NOT_VERIFIED",
        "CEX_BROKER_RECONCILIATION_UNAVAILABLE",
        "CHAT_APPROVAL_CONSUMED",
        "CHAT_APPROVAL_EXPIRED",
        "CHAT_BIOMETRIC_REQUIRED",
        "CHAT_CONNECTIONS_REQUIRED",
        "CHAT_DATA_UNAVAILABLE",
        "CHAT_MESSAGE_INVALID",
        "CHAT_ONE_ACTION_AT_A_TIME",
        "CHAT_PLAN_INVALID",
        "CHAT_SECRET_REJECTED",
        "CHAT_TRANSACTION_NOT_CONFIGURED",
        "CHAT_TRANSACTION_UNCERTAIN",
        "CURRENT_REGISTRATION_CONSENT_AND_FEE_GRANT_REQUIRED",
        "DELEGATED_EXECUTION_NOT_CONFIGURED",
        "DELEGATED_SIGNER_MISMATCH",
        "DEVICE_ENROLLMENT_REQUIRED",
        "EVM_DEVICE_WALLET_BINDING_REQUIRED",
        "EXCHANGE_AUTHENTICATION_FAILED",
        "EXCHANGE_CONNECTION_FAILED",
        "EXCHANGE_NETWORK_UNAVAILABLE",
        "EXCHANGE_RATE_LIMITED",
        "FEE_CREDIT_REQUIRED",
        "FEE_ORDER_BINDING_UNCERTAIN",
        "FEE_RECONCILIATION_UNAVAILABLE",
        "FEE_RESERVATION_NOT_CURRENT",
        "FEE_SERVICE_OUTCOME_UNCERTAIN",
        "HYPERLIQUID_BUILDER_FEE_POLICY_REQUIRED",
        "INDEPENDENT_APPROVAL_KEY_REQUIRED",
        "INFERENCE_ACCOUNT_APPROVAL_CANCELLED",
        "INFERENCE_ACCOUNT_AUTHENTICATION_FAILED",
        "INFERENCE_ACCOUNT_BUSY",
        "INFERENCE_ACCOUNT_CHALLENGE_INVALID",
        "INFERENCE_ACCOUNT_CONSENT_REQUIRED",
        "INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED",
        "INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED",
        "INFERENCE_ACCOUNT_SIGNER_REQUIRED",
        "INFERENCE_ACCOUNT_UNAVAILABLE",
        "INVALID_OAUTH_CALLBACK",
        "INVALID_OAUTH_STATE",
        "INVALID_PAPER_WORKSPACE",
        "INVALID_PUBLIC_MARKET",
        "INVALID_TRADE_EXPIRY",
        "INVALID_TRADING_GRANT",
        "KRAKEN_CLI_COMMAND_FAILED_NO_AUTOMATIC_RETRY",
        "KRAKEN_CLI_PAPER_MODE_NOT_CONFIRMED",
        "LIVE_EXECUTION_DISABLED",
        "MISSING_API_PASSPHRASE",
        "MISSING_LOCAL_EXCHANGE_CREDENTIALS",
        "NATIVE_CREDENTIAL_SETUP_REQUIRED",
        "NATIVE_DEX_DRIVER_NOT_CONFIGURED",
        "NATIVE_HOST_INTEGRATION_REQUIRED",
        "NATIVE_PREPARED_SWAP_EXECUTOR_REQUIRED",
        "NATIVE_PUBLIC_REPLY_REQUIRED",
        "OAUTH_APP_CONFIGURATION_REQUIRED",
        "OAUTH_AUTHORIZATION_CANCELLED",
        "OAUTH_SCOPE_VERIFICATION_REQUIRED",
        "OAUTH_TOKEN_EXCHANGE_FAILED",
        "OAUTH_TOKEN_EXPIRED",
        "OFFICIAL_CLI_PUBLIC_DATA_UNAVAILABLE",
        "ONBOARDING_ALREADY_ACTIVE",
        "ONECLAW_USER_AUTHORIZATION_REQUIRED",
        "ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
        "OWNER_DEVICE_AUTHORIZATION_REQUIRED",
        "OWNER_DEVICE_CONFIRMATION_REQUIRED",
        "OWNER_KEY_USE_FORBIDDEN",
        "PREPARED_SWAP_BUNDLE_REQUIRED",
        "PROTECTED_BASE_USDC_RESERVATION_REQUIRED",
        "PROTECTED_CEX_BROKER_SERVICES_REQUIRED",
        "PROTECTED_DEX_DELEGATION_REQUIRED",
        "PROTECTED_EXCHANGE_SIGNER_REQUIRED",
        "PROTECTED_JUPITER_EXECUTOR_REQUIRED",
        "PROTECTED_PLATFORM_FEE_SERVICES_REQUIRED",
        "PUBLIC_MARKET_PROVIDER_REQUIRED",
        "RAYDIUM_TOKEN_ACCOUNT_REQUIRED",
        "ROBINHOOD_TEE_REQUEST_REJECTED",
        "ROBINHOOD_TEE_SIGNATURE_REJECTED",
        "SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED",
        "SIGNING_ROUTE_REQUIRED",
        "SOLANA_USER_FEE_PAYER_REQUIRED",
        "STALE_PUBLIC_TICKER",
        "SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
        "TEE_PROTECTED_EXECUTION_REQUIRED",
        "TEE_PROTECTED_EGRESS_REQUIRED",
        "TEE_PROTECTED_EXECUTION_UNCERTAIN",
        "TEE_PROTECTED_INFERENCE_REQUIRED",
        "TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED",
        "TRADING_AUTHORIZATION_REQUIRED",
        "TRADING_GRANT_EXPIRED",
        "TRADING_GRANT_REVOKED",
        "TRADING_MODE_MISMATCH",
        "TRADING_PAIR_UNVERIFIED",
        "TRADING_STOPPED",
        "TRUSTED_CURRENT_TIME_REQUIRED",
        "UNSUPPORTED_PUBLIC_MARKET",
        "UNVERIFIED_DEX_CONFIGURATION",
        "UNVERIFIED_KRAKEN_CLI_BINARY",
        "UNVERIFIED_OFFICIAL_CLI",
        "UNVERIFIED_PUBLIC_TICKER",
        "VERIFIED_EVM_WALLET_DRIVER_REQUIRED",
        "VERIFIED_REGISTERED_DEVICE_REQUIRED",
        "VERIFIED_SOLANA_DRIVER_REQUIRED",
    )
    // I_Mortal public error catalog END
    fun requireEnvelope(root: JSONObject, expectedId: String) {
        require(root.opt("channel") == "imortal.trading.v1" && root.opt("id") == expectedId && root.opt("ok") is Boolean) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
        val ok = root.opt("ok") == true
        val allowed = if(ok) setOf("channel", "id", "ok", "result") else setOf("channel", "id", "ok", "error")
        require(root.keys().asSequence().all { it in allowed }) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
        if(!ok) {
            val error = root.opt("error")
            require(root.length() == 4 && error is String && error.length in 1..128 && Regex("[A-Z][A-Z0-9_]*").matches(error) && error in publicErrorCodes) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
        }
    }
    private val secretFields = setOf("privatekey","encryptedprivatekey","walletprivatekey","signingprivatekey",
        "secretkey","seed","encryptedseed","seedphrase","recoveryphrase","mnemonic","apikey","apisecret",
        "clientsecret","password","smtppassword","accesstoken","refreshtoken","credentials","privatekeypem","apitoken","authtoken","bearertoken","idtoken","sessiontoken","tradingsession","passphrase","privatekeyder","ownerprivatekey","ownerkey","signerhandle","signingkey","databaseurl","connectionstring","applicationcredentials","env","environment","environmentvariables","processenv","dotenv","googleapplicationcredentials","dkgroundpackage","encryptedkey","encryptedkeyblob","keybackup","keyblob","keyciphertext","keyfragment","keymaterial","keyshare","noncepair","partialsignature","presignature","presignaturesecret","privatekeyblob","privatekeyshare","privatescalar","sealedkey","secretfragment","secretnonce","secretshare","secretsharebytes","sharefragment","signatureshare","signingkeyshare","signingnonce","taskkeyshare","thresholdkeyshare","thresholdshare","wrappedkey","wrappedkeyblob")
    private val secretSuffix = Regex("(?:password|passphrase|passcode|otp|totp|verificationcode|recoverycode|privatekey|privatekeypem|privatekeyder|apikey|apisecret|apitoken|authtoken|bearertoken|idtoken|secret|signingkey|accesskey|accesskeyid|secretaccesskey|accesstoken|refreshtoken|sessiontoken|tradingsession|credentials|cookie|signerhandle|deviceproof|attestationproof|sessionproof|connectionstring|databaseurl|keyshare|thresholdshare|secretshare|sharefragment|keyfragment|secretfragment|privatescalar|partialsignature|signatureshare|secretnonce|signingnonce|noncepair|presignature|presignaturesecret|dkgroundpackage|policy|policies|policycontent|policycontents|policybody|policydocument|policyrules|policydecisiontrace|policyartifact|policybundle|policyfile|policysource|policyconfig|policysnapshot)$")
    private fun forbiddenField(key: String): Boolean {
        val normalized = java.text.Normalizer.normalize(key, java.text.Normalizer.Form.NFKC)
            .lowercase(java.util.Locale.ROOT).replace(Regex("[^a-z0-9]"), "")
        return normalized in secretFields || secretSuffix.containsMatchIn(normalized)
    }
    private val privatePem = Regex("-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----")
    private val tradingSession = Regex("trade_[a-f0-9]{64}", RegexOption.IGNORE_CASE)
    fun parse(raw: String): JSONObject {
        require(raw.length <= 262000 && raw.toByteArray(Charsets.UTF_8).size <= 262000) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
        NativeJsonBoundary.parse(raw, 262000)
        // Android org.json accepts non-standard syntax. Validate strict JSON
        // and bound nesting with the platform's streaming reader FIRST.
        android.util.JsonReader(java.io.StringReader(raw)).use { reader ->
            reader.isLenient = false
            var depth = 0; var tokens = 0
            while (reader.peek() != android.util.JsonToken.END_DOCUMENT) {
                tokens++; require(tokens <= 40000) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
                when (reader.peek()) {
                    android.util.JsonToken.BEGIN_OBJECT -> { depth++; require(depth <= 33) { "NATIVE_PUBLIC_REPLY_REQUIRED" }; reader.beginObject() }
                    android.util.JsonToken.BEGIN_ARRAY -> { depth++; require(depth <= 33) { "NATIVE_PUBLIC_REPLY_REQUIRED" }; reader.beginArray() }
                    android.util.JsonToken.END_OBJECT -> { reader.endObject(); depth-- }
                    android.util.JsonToken.END_ARRAY -> { reader.endArray(); depth-- }
                    android.util.JsonToken.NAME -> require(!forbiddenField(reader.nextName())) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
                    android.util.JsonToken.STRING -> {
                        val text = reader.nextString()
                        require(!privatePem.containsMatchIn(text) && !tradingSession.containsMatchIn(text)) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
                    }
                    android.util.JsonToken.NUMBER -> reader.nextString()
                    android.util.JsonToken.BOOLEAN -> reader.nextBoolean()
                    android.util.JsonToken.NULL -> reader.nextNull()
                    else -> error("NATIVE_PUBLIC_REPLY_REQUIRED")
                }
            }
        }
        val root = JSONObject(raw)
        val pending = java.util.ArrayDeque<Pair<Any?, Int>>(); pending.add(root to 0)
        var nodes = 0; var textBytes = 0
        while (pending.isNotEmpty()) {
            val (item, level) = pending.removeLast(); nodes++
            require(nodes <= 20000 && level <= 32) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
            when (item) {
                is JSONObject -> for (key in item.keys()) {
                    require(!forbiddenField(key)) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
                    textBytes += key.toByteArray(Charsets.UTF_8).size; pending.add(item.get(key) to level + 1)
                }
                is JSONArray -> { require(item.length() <= 20000) { "NATIVE_PUBLIC_REPLY_REQUIRED" }; for (i in 0 until item.length()) pending.add(item.get(i) to level + 1) }
                is String -> { textBytes += item.toByteArray(Charsets.UTF_8).size; require(!privatePem.containsMatchIn(item) && !tradingSession.containsMatchIn(item)) { "NATIVE_PUBLIC_REPLY_REQUIRED" } }
                is Number -> require(item.toDouble().isFinite()) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
                is Boolean -> Unit
                else -> require(item == null || item === JSONObject.NULL) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
            }
            require(textBytes <= 262000) { "NATIVE_PUBLIC_REPLY_REQUIRED" }
        }
        return root
    }
}
