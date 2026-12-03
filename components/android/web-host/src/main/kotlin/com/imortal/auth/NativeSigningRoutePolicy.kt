package com.imortal.auth

/** Native routing only, never a boolean enrollment or transaction approval. */
enum class NativeSigningRoute(val wire: String) {
    MANUAL_GATEWAY("manual-tee-hsm"), AGENT_ONECLAW("agent-1claw-tee")
}
object NativeSigningRoutePolicy {
    fun route(method: String): NativeSigningRoute? = when(method) {
        "chat-transaction-prepare", "chat-transaction-execute" -> NativeSigningRoute.MANUAL_GATEWAY
        "agent-start", "chat-agent-start" -> NativeSigningRoute.AGENT_ONECLAW
        else -> null
    }
    fun allows(method: String, payloadKeys: Set<String>?, intentKeys: Set<String>? = null, action: String? = null): Boolean {
        if(route(method) == null) return true
        val expected = when(method) {
            "chat-transaction-prepare" -> setOf("intent")
            "chat-transaction-execute" -> setOf("requestId")
            "agent-start" -> setOf("connectionId")
            "chat-agent-start" -> setOf("selection")
            else -> return false
        }
        if(payloadKeys != expected) return false
        if(method == "chat-transaction-prepare") {
            if(intentKeys == null || "action" !in intentKeys || action !in setOf("swap", "sell", "send", "buy") ||
                !setOf("action", "network", "asset", "amount", "recipient", "outputAsset", "exchangeId").containsAll(intentKeys)) return false
        }
        return true
    }
}
