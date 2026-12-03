import Foundation

/// Native-selected routing only; not enrollment, approval or signing authority.
public enum NativeSigningRoute: String { case manualGateway = "manual-tee-hsm", agentOneClaw = "agent-1claw-tee" }
public enum NativeSigningRoutePolicy {
    public static func route(for method: String) -> NativeSigningRoute? {
        switch method {
        case "chat-transaction-prepare", "chat-transaction-execute": return .manualGateway
        case "agent-start", "chat-agent-start": return .agentOneClaw
        default: return nil
        }
    }
    public static func allows(method: String, payloadKeys: Set<String>?, intentKeys: Set<String>? = nil, action: String? = nil) -> Bool {
        guard route(for: method) != nil else { return true }
        let expected: Set<String>
        switch method {
        case "chat-transaction-prepare": expected = ["intent"]
        case "chat-transaction-execute": expected = ["requestId"]
        case "agent-start": expected = ["connectionId"]
        case "chat-agent-start": expected = ["selection"]
        default: return false
        }
        guard payloadKeys == expected else { return false }
        if method == "chat-transaction-prepare" {
            guard let intentKeys, let action, ["swap", "sell", "send", "buy"].contains(action),
                  intentKeys.contains("action"), intentKeys.isSubset(of: ["action", "network", "asset", "amount", "recipient", "outputAsset", "exchangeId"]) else { return false }
        }
        return true
    }
}
