import Foundation
import CoreFoundation
import WebKit

// I_Mortal raw reply guard. Validate grammar, then inspect names before using
// Foundation's normalized dictionary. Typed WKScriptMessage objects cannot
// represent duplicate keys; the serialized request is checked here as well.
// Internal for @testable parity checks; no public API or signing authority.
enum NativeJsonBoundary {
    // I_Mortal public error catalog BEGIN
    private static let publicErrorCodes: Set<String> = [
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
    ]
    // I_Mortal public error catalog END
    enum Failure: Error { case invalid }
    static func allowsResult(_ method: String, _ reply: [String: Any]) -> Bool {
        if !["enroll", "status"].contains(method) { return true }
        func flag(_ value: Any?) -> Bool? {
            guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
            return number.boolValue
        }
        guard let ok = flag(reply["ok"]) else { return false }
        if !ok { return true }
        func text(_ value: Any?, _ max: Int) -> Bool {
            guard let value = value as? String else { return false }
            return (1...max).contains(value.utf16.count)
        }
        func time(_ value: Any?) -> Bool {
            guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return false }
            let value = number.doubleValue
            return value > 0 && value <= 9007199254740991 && value == value.rounded(.down)
        }
        func known(_ value: [String: Any], _ required: Set<String>, _ optional: Set<String> = []) -> Bool {
            return required.isSubset(of: Set(value.keys)) && Set(value.keys).isSubset(of: required.union(optional))
        }
        if method == "enroll" {
            guard let value = reply["result"] as? [String: Any], known(value,["ownerDeviceId","deviceAuthenticated","paperReady","liveEnrollmentReady","liveAuthorized","expiresAt"]),
                  text(value["ownerDeviceId"],256), let owner = value["ownerDeviceId"] as? String,
                  owner.range(of: "\\A[A-Za-z0-9_.:@+-]+\\z", options: .regularExpression) != nil,
                  ["deviceAuthenticated","paperReady","liveEnrollmentReady"].allSatisfy({ flag(value[$0]) != nil }),
                  flag(value["liveAuthorized"]) == false, time(value["expiresAt"]) else { return false }
            return true
        }
        guard let rows = reply["result"] as? [Any], rows.count <= 100 else { return false }
        for item in rows {
            guard let value = item as? [String: Any] else { return false }
            if value["tradingAuthorized"] != nil || value["appLoginAllowed"] != nil {
                guard known(value,["connectionId","exchangeId","mode","expiresAt","connected","tradingAuthorized","appLoginAllowed"]),
                      flag(value["tradingAuthorized"]) == true, flag(value["appLoginAllowed"]) == false else { return false }
            } else {
                guard known(value,["connectionId","exchangeId","network","tradeExpiry","mode","expiresAt","connected"],["market"]), text(value["network"],128) else { return false }
                if !(value["tradeExpiry"] is NSNull) {
                    guard let expiry = value["tradeExpiry"] as? String, ["1h","2h","4h","8h","12h","1d","3d","1w","2w","1mo","2mo","3mo","6mo"].contains(expiry) else { return false }
                }
                if value["market"] != nil && !text(value["market"],161) { return false }
            }
            guard let id = value["connectionId"] as? String, isWireId(id), text(value["exchangeId"],40),
                  let mode = value["mode"] as? String, ["paper","live"].contains(mode), time(value["expiresAt"]),
                  let connected = flag(value["connected"]), !(mode == "paper" && connected) else { return false }
        }
        return true
    }
    static func allowsReply(_ reply: [String: Any], _ expectedId: String) -> Bool {
        guard reply["channel"] as? String == "imortal.trading.v1", reply["id"] as? String == expectedId,
              let ok = reply["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID() else { return false }
        let allowed: Set<String> = ok.boolValue ? ["channel", "id", "ok", "result"] : ["channel", "id", "ok", "error"]
        guard Set(reply.keys).isSubset(of: allowed) else { return false }
        if !ok.boolValue {
            guard reply.count == 4, let code = reply["error"] as? String, (1...128).contains(code.utf16.count),
                  code.range(of: "\\A[A-Z][A-Z0-9_]*\\z", options: .regularExpression) != nil,
                  publicErrorCodes.contains(code) else { return false }
        }
        return true
    }
    static func isWireId(_ text: String) -> Bool {
        guard text.utf16.count == 36, let uuid = UUID(uuidString: text) else { return false }
        return uuid.uuidString.lowercased() == text.lowercased()
    }
    static func signingValuesAllowed(_ method: String, _ payload: [String: Any]?) -> Bool {
        let field: String
        switch method {
        case "chat-transaction-prepare": field = "intent"
        case "chat-transaction-execute": field = "requestId"
        case "agent-start": field = "connectionId"
        case "chat-agent-start": field = "selection"
        default: return true
        }
        guard let payload, payload.count == 1, let value = payload[field] else { return false }
        if field == "selection" {
            let fields: Set<String> = ["action","exchangeId","network","mode","tradeExpiry","market","limits"]
            guard let s = value as? [String: Any], Set(s.keys) == fields,
                  fields.subtracting(["limits"]).allSatisfy({ key in guard let text=s[key] as? String else { return false }; return (1...2048).contains(text.utf16.count) }),
                  s["action"] as? String == "start", ["paper","live"].contains(s["mode"] as? String ?? ""),
                  ["1h","2h","4h","8h","12h","1d","3d","1w","2w","1mo","2mo","3mo","6mo"].contains(s["tradeExpiry"] as? String ?? ""),
                  let market=s["market"] as? String, let l=s["limits"] as? [String: Any] else { return false }
            func matches(_ text: String, _ pattern: String) -> Bool { text.range(of: "\\A(?:"+pattern+")\\z", options: .regularExpression) != nil }
            guard matches(market,"[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}"), market.components(separatedBy: "/")[0] != market.components(separatedBy: "/")[1] else { return false }
            func number(_ key: String, _ pattern: String) -> Bool { guard let n=l[key] as? String else { return false }; return matches(n,pattern) }
            func padded(_ text: String, _ count: Int) -> String { String(repeating: "0", count: count-text.count)+text }
            if l["maxInputUnits"] != nil {
                guard Set(l.keys) == Set(["maxInputUnits","maxTotalInputUnits","maxSlippageBps"]), number("maxInputUnits","[1-9][0-9]{0,77}"), number("maxTotalInputUnits","[1-9][0-9]{0,77}"),
                      let b=l["maxSlippageBps"] as? NSNumber, CFGetTypeID(b) != CFBooleanGetTypeID(), b.doubleValue.isFinite, b.doubleValue >= 0, b.doubleValue <= 10000, b.doubleValue.rounded(.towardZero) == b.doubleValue else { return false }
                return padded(l["maxTotalInputUnits"] as! String,78) >= padded(l["maxInputUnits"] as! String,78)
            }
            func scaled(_ key: String) -> String { let p=(l[key] as! String).components(separatedBy: "."); let f=p.count==2 ? p[1] : ""; return padded(p[0],24)+f+String(repeating:"0",count:18-f.count) }
            return Set(["maxNotional","maxTotalNotional"]).isSubset(of:Set(l.keys)) && Set(l.keys).isSubset(of:Set(["maxNotional","maxTotalNotional","maxAmount"])) && l.keys.allSatisfy { number($0,"(?:0|[1-9][0-9]{0,23})(?:\\.[0-9]{1,18})?") && matches(l[$0] as! String,".*[1-9].*") } && scaled("maxTotalNotional") >= scaled("maxNotional")
        }
        if field == "intent" {
            guard let intent = value as? [String: Any], let action = intent["action"] as? String,
                  ["swap", "sell", "send", "buy"].contains(action) else { return false }
            if let supplied = intent["amount"] {
                guard let amount = supplied as? String,
                      amount.range(of: "\\A(?:0|[1-9][0-9]{0,23})(?:\\.[0-9]{1,18})?\\z", options: .regularExpression) != nil,
                      amount.range(of: "[1-9]", options: .regularExpression) != nil else { return false }
            }
            return intent.allSatisfy { key, item in
                guard ["action", "network", "asset", "amount", "recipient", "outputAsset", "exchangeId"].contains(key),
                      let text = item as? String else { return false }
                return (1...2048).contains(text.utf16.count)
            }
        }
        guard let text = value as? String else { return false }
        return isWireId(text)
    }
    static func validate(_ data: Data) throws {
        guard !data.isEmpty && data.count <= 262000 else { throw Failure.invalid }
        _ = try JSONSerialization.jsonObject(with: data)
        let bytes = Array(data)
        var at = 0
        func whitespace() {
            while at < bytes.count && [UInt8(32), 9, 10, 13].contains(bytes[at]) { at += 1 }
        }
        func string() throws -> String {
            guard at < bytes.count, bytes[at] == 34 else { throw Failure.invalid }
            let start = at
            at += 1
            while at < bytes.count {
                let byte = bytes[at]; at += 1
                if byte == 92 { at += 1; continue }
                if byte == 34 {
                    guard let value = try JSONSerialization.jsonObject(
                        with: Data(bytes[start..<at]), options: [.fragmentsAllowed]) as? String else { throw Failure.invalid }
                    return value
                }
            }
            throw Failure.invalid
        }
        func visit(_ depth: Int) throws {
            guard depth <= 64 else { throw Failure.invalid }
            whitespace()
            guard at < bytes.count else { throw Failure.invalid }
            let token = bytes[at]
            if token == 123 {
                at += 1; whitespace()
                if at < bytes.count, bytes[at] == 125 { at += 1; return }
                var names = Set<String>()
                while true {
                    whitespace()
                    let name = try string()
                    guard names.insert(name).inserted else { throw Failure.invalid }
                    whitespace()
                    guard at < bytes.count, bytes[at] == 58 else { throw Failure.invalid }
                    at += 1; try visit(depth + 1); whitespace()
                    guard at < bytes.count else { throw Failure.invalid }
                    let end = bytes[at]; at += 1
                    if end == 125 { return }
                    guard end == 44 else { throw Failure.invalid }
                }
            } else if token == 91 {
                at += 1; whitespace()
                if at < bytes.count, bytes[at] == 93 { at += 1; return }
                while true {
                    try visit(depth + 1); whitespace()
                    guard at < bytes.count else { throw Failure.invalid }
                    let end = bytes[at]; at += 1
                    if end == 93 { return }
                    guard end == 44 else { throw Failure.invalid }
                }
            } else if token == 34 { _ = try string() }
            else {
                let start = at
                while at < bytes.count && ![UInt8(32), 9, 10, 13, 44, 93, 125].contains(bytes[at]) { at += 1 }
                guard at > start else { throw Failure.invalid }
                if token == 45 || (token >= 48 && token <= 57) {
                    let text = String(decoding: bytes[start..<at], as: UTF8.self)
                    guard let number = Double(text), number.isFinite else { throw Failure.invalid }
                }
            }
        }
        try visit(0); whitespace()
        guard at == bytes.count else { throw Failure.invalid }
    }
}

/// Implement using native authenticated sessions, hardware enrollment and the
/// device-approved CEX/DEX policy. No browser account flags may supply identity.
/// Honor Task cancellation at protected-operation boundaries. A stopped UI does
/// not undo signatures/orders already committed; never retry uncertain writes.
/// I_Mortal publication requires current account/device/revocation and release
/// acceptance in the protected backend. WebView generation checks are not that proof.
@MainActor public protocol NativeTradingBackend: AnyObject {
    func handle(request: Data, sourceOrigin: String) async throws -> Data
}

/// No default forwarding implementation. The app must verify native sessions,
/// exact per-action device approval/delegation and protected signer provenance.
/// The route is selected natively; public keys/fingerprints only verify authority.
@MainActor public protocol NativeSigningBackend: NativeTradingBackend {
    func handleSigning(request: Data, sourceOrigin: String, route: NativeSigningRoute) async throws -> Data
}

/// iOS + macOS bridge. Neither platform executes downloaded desktop CLIs.
@MainActor public final class NativeTradingWebView: NSObject, WKScriptMessageHandlerWithReply, WKNavigationDelegate {
    public enum Failure: Error { case invalidOrigin }
    public let webView: WKWebView
    private let allowedOrigin: String
    private let backend: NativeTradingBackend?
    private var generation = 0
    private var busy = false
    private var closed = false
    private var failed = false
    private var requestTask: Task<Void, Never>?
    private var deadlineTask: Task<Void, Never>?
    private func cancelPending() {
        if busy { failed = true }
        requestTask?.cancel(); deadlineTask?.cancel()
    }
    private static let methods: Set<String> = ["transaction-history", "bankr-credits-history", "bankr-credits-status", "bankr-credits-review", "bankr-credits-pay", "bankr-club-checkout-prepare", "bankr-club-checkout-fund", "bankr-club-checkout-status", "bankr-club-checkout-review", "bankr-club-checkout-pay", "bankr-club-checkout-cancel", "bankr-club-checkout-history", "bankr-club-status", "bankr-club-quote", "inference-account-status", "inference-account-connect", "inference-account-create", "inference-account-disconnect", "bankr-account-begin", "bankr-account-verify", "bankr-account-resume", "bankr-account-status", "bankr-account-cancel", "bankr-chat-clear", "chat-agent-start", "chat-transaction-prepare", "chat-transaction-execute", "bankr-status", "bankr-chat", "agent-start", "agent-stop", "cex-link-existing", "cex-link-status", "agent-stoppable-connections", "agent-trade-performance", "paper-quote", "enroll", "connect", "paper-order", "status", "disconnect", "revoke", "onboard"]
    public init(walletURL: URL, backend: NativeTradingBackend? = nil) throws {
        guard let origin = Self.origin(walletURL), walletURL.query == nil,
              walletURL.fragment == nil else { throw Failure.invalidOrigin }
        allowedOrigin = origin
        self.backend = backend
        let configuration = WKWebViewConfiguration()
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        webView = WKWebView(frame: .zero, configuration: configuration)
        super.init()
        configuration.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "imortalTrading")
        webView.navigationDelegate = self
        webView.load(URLRequest(url: walletURL))
    }
    private static func origin(_ url: URL) -> String? {
        guard let scheme = url.scheme, let host = url.host,
              url.user == nil, url.password == nil else { return nil }
        return origin(scheme: scheme, host: host, port: url.port)
    }
    private static func origin(scheme: String, host: String, port: Int?) -> String? {
        guard scheme.lowercased() == "https", !host.isEmpty else { return nil }
        if let port, !(1...65535).contains(port) { return nil }
        let normalizedHost = host.lowercased()
        let formatted = normalizedHost.contains(":") && !normalizedHost.hasPrefix("[")
            ? "[\(normalizedHost)]" : normalizedHost
        let suffix = port.flatMap { $0 == 443 ? nil : ":\($0)" } ?? ""
        return "https://\(formatted)\(suffix)"
    }
    public func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        generation += 1
        cancelPending()
        guard !closed, navigationAction.targetFrame?.isMainFrame == true,
              let url = navigationAction.request.url, Self.origin(url) == allowedOrigin else { decisionHandler(.cancel); return }
        decisionHandler(.allow)
    }
    private func canReply(_ started: Int) -> Bool {
        guard !closed, started == generation, let currentURL = webView.url else { return false }
        return Self.origin(currentURL) == allowedOrigin
    }

    public func userContentController(_ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage, replyHandler: @escaping (Any?, String?) -> Void) {
        let securityOrigin = message.frameInfo.securityOrigin
        guard !closed, message.frameInfo.isMainFrame,
              Self.origin(scheme: securityOrigin.protocol, host: securityOrigin.host,
                          port: securityOrigin.port == 0 ? nil : securityOrigin.port) == allowedOrigin,
              let currentURL = webView.url, Self.origin(currentURL) == allowedOrigin,
              let body = message.body as? [String: Any],
              Set(body.keys).isSubset(of: ["channel", "id", "method", "payload"]),
              (body["payload"] == nil || body["payload"] is [String: Any]),
              body["channel"] as? String == "imortal.trading.v1",
              let id = body["id"] as? String, NativeJsonBoundary.isWireId(id),
              let method = body["method"] as? String, Self.methods.contains(method),
              NativeRequestBounds.allows(body),
              let bytes = try? JSONSerialization.data(withJSONObject: body), bytes.count <= 32768 else {
            replyHandler(nil, "Invalid native trading request"); return
        }
        func failure(_ code: String) -> [String: Any] { ["channel": "imortal.trading.v1", "id": id, "ok": false, "error": code] }
        do { try NativeJsonBoundary.validate(bytes) }
        catch { replyHandler(nil, "Invalid native trading request"); return }
        let payload = body["payload"] as? [String: Any]
        guard NativeJsonBoundary.signingValuesAllowed(method, payload) else {
            replyHandler(failure("SIGNING_ROUTE_REQUIRED"), nil); return
        }
        let intent = payload?["intent"] as? [String: Any]
        guard NativeSigningRoutePolicy.allows(method: method, payloadKeys: payload.map { Set($0.keys) }, intentKeys: intent.map { Set($0.keys) }, action: intent?["action"] as? String) else {
            replyHandler(failure("SIGNING_ROUTE_REQUIRED"), nil); return
        }
        let signingRoute = NativeSigningRoutePolicy.route(for: method)
        guard signingRoute == nil || backend is NativeSigningBackend else {
            replyHandler(failure("NATIVE_HOST_INTEGRATION_REQUIRED"), nil); return
        }
        guard !busy else { replyHandler(failure("ONBOARDING_ALREADY_ACTIVE"), nil); return }
        guard !failed, let backend else { replyHandler(failure("NATIVE_HOST_INTEGRATION_REQUIRED"), nil); return }
        let started = generation
        busy = true
        deadlineTask = Task { @MainActor in
            do { try await Task.sleep(nanoseconds: 110_000_000_000) } catch { return }
            guard !self.closed, !self.failed, self.busy, started == self.generation else { return }
            self.failed = true
            self.requestTask?.cancel()
            if self.canReply(started) { replyHandler(failure("NATIVE_HOST_INTEGRATION_REQUIRED"), nil) }
        }
        requestTask = Task { @MainActor in
            defer { self.busy = false; self.deadlineTask?.cancel(); self.requestTask = nil }
            do {
                try Task.checkCancellation()
                let response: Data
                if let signingRoute, let signingBackend = backend as? NativeSigningBackend {
                    response = try await signingBackend.handleSigning(request: bytes, sourceOrigin: allowedOrigin, route: signingRoute)
                } else {
                    response = try await backend.handle(request: bytes, sourceOrigin: allowedOrigin)
                }
                try Task.checkCancellation()
                guard !failed, canReply(started) else { return }
                guard NativeReplyPolicy.bounded(response) else {
                    failed = true
                    replyHandler(nil, "Native document changed or invalid response"); return
                }
                try NativeJsonBoundary.validate(response)
                guard let reply = try JSONSerialization.jsonObject(with: response) as? [String: Any],
                      NativeJsonBoundary.allowsReply(reply, id),
                      NativeJsonBoundary.allowsResult(method, reply),
                      NativeReplyPolicy.allows(reply),
                      reply["id"] as? String == id, reply["channel"] as? String == "imortal.trading.v1" else {
                    failed = true
                    replyHandler(nil, "Native document changed or invalid response"); return
                }
                replyHandler(reply, nil)
            } catch {
                guard !failed, !Task.isCancelled, canReply(started) else { return }
                failed = true
                replyHandler(failure("NATIVE_HOST_INTEGRATION_REQUIRED"), nil)
            }
        }
    }
    /// Call when tearing down the screen; WKUserContentController retains handlers.
    public func close() {
        guard !closed else { return }
        closed = true
        cancelPending()
        generation += 1
        webView.stopLoading()
        webView.configuration.userContentController.removeScriptMessageHandler(forName: "imortalTrading", contentWorld: .page)
        webView.navigationDelegate = nil
    }
}

// Shared by iOS and macOS. This validates public JSON, never exports a key.
internal enum NativeReplyPolicy {
    private static let secretFields: Set<String> = ["privatekey","encryptedprivatekey","walletprivatekey","signingprivatekey",
        "secretkey","seed","encryptedseed","seedphrase","recoveryphrase","mnemonic","apikey","apisecret",
        "clientsecret","password","smtppassword","accesstoken","refreshtoken","credentials","privatekeypem","apitoken","authtoken","bearertoken","idtoken","sessiontoken","tradingsession","passphrase","privatekeyder","ownerprivatekey","ownerkey","signerhandle","signingkey","databaseurl","connectionstring","applicationcredentials","env","environment","environmentvariables","processenv","dotenv","googleapplicationcredentials","dkgroundpackage","encryptedkey","encryptedkeyblob","keybackup","keyblob","keyciphertext","keyfragment","keymaterial","keyshare","noncepair","partialsignature","presignature","presignaturesecret","privatekeyblob","privatekeyshare","privatescalar","sealedkey","secretfragment","secretnonce","secretshare","secretsharebytes","sharefragment","signatureshare","signingkeyshare","signingnonce","taskkeyshare","thresholdkeyshare","thresholdshare","wrappedkey","wrappedkeyblob"]
    private static let secretSuffix = try! NSRegularExpression(pattern: "(?:password|passphrase|passcode|otp|totp|verificationcode|recoverycode|privatekey|privatekeypem|privatekeyder|apikey|apisecret|apitoken|authtoken|bearertoken|idtoken|secret|signingkey|accesskey|accesskeyid|secretaccesskey|accesstoken|refreshtoken|sessiontoken|tradingsession|credentials|cookie|signerhandle|deviceproof|attestationproof|sessionproof|connectionstring|databaseurl|keyshare|thresholdshare|secretshare|sharefragment|keyfragment|secretfragment|privatescalar|partialsignature|signatureshare|secretnonce|signingnonce|noncepair|presignature|presignaturesecret|dkgroundpackage|policy|policies|policycontent|policycontents|policybody|policydocument|policyrules|policydecisiontrace|policyartifact|policybundle|policyfile|policysource|policyconfig|policysnapshot)$")
    private static let privatePem = try! NSRegularExpression(pattern: "-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----")
    private static let tradingSession = try! NSRegularExpression(pattern: "trade_[a-f0-9]{64}", options: .caseInsensitive)
    static func bounded(_ data: Data) -> Bool {
        guard data.count <= 262000, let text = String(data: data, encoding: .utf8) else { return false }
        var depth = 0; var quoted = false; var escaped = false
        for c in text {
            if quoted { if escaped { escaped = false } else if c == "\\" { escaped = true } else if c == "\"" { quoted = false } }
            else if c == "\"" { quoted = true }
            else if c == "{" || c == "[" { depth += 1; if depth > 33 { return false } }
            else if c == "}" || c == "]" { depth -= 1 }
        }
        return true
    }
    static func allows(_ root: Any) -> Bool {
        var pending: [(Any, Int)] = [(root, 0)]; var nodes = 0; var textBytes = 0
        while let (item, depth) = pending.popLast() {
            nodes += 1; if nodes > 20000 || depth > 32 { return false }
            if let object = item as? [String: Any] {
                for (key, value) in object {
                    let normalized = key.precomposedStringWithCompatibilityMapping.lowercased().unicodeScalars.filter { (97...122).contains($0.value) || (48...57).contains($0.value) }.map { String($0) }.joined()
                    if secretFields.contains(normalized) || secretSuffix.firstMatch(in: normalized, range: NSRange(normalized.startIndex..., in: normalized)) != nil { return false }
                    textBytes += key.utf8.count; pending.append((value, depth + 1))
                }
            } else if let array = item as? [Any] {
                if array.count > 20000 { return false }; pending.append(contentsOf: array.map { ($0, depth + 1) })
            } else if let text = item as? String {
                textBytes += text.utf8.count
                if privatePem.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil || tradingSession.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil { return false }
            } else if let number = item as? NSNumber { if !number.doubleValue.isFinite { return false } }
            else if !(item is NSNull) { return false }
            if textBytes > 262000 { return false }
        }
        return true
    }
}
