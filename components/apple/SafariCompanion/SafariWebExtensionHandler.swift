import SafariServices

/// The browser companion has no protected wallet bridge. Do not inspect, log,
/// echo or forward incoming browser payloads into a signer or credential store.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let response = NSExtensionItem()
        let unavailable = ["error": "IMORTAL_PROTECTED_WALLET_UNAVAILABLE"]
        if #available(iOS 15.0, macOS 11.0, *) {
            response.userInfo = [SFExtensionMessageKey: unavailable]
        } else {
            response.userInfo = ["message": unavailable]
        }
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }
}
