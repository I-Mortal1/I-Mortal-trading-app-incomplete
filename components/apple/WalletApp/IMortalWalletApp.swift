import SwiftUI
import WebKit
#if os(macOS)
import AppKit
#else
import UIKit
#endif

@main
struct IMortalWalletPreviewApp: App {
    var body: some Scene {
        WindowGroup("I-MortalWallet · UI preview") {
            WalletPreview()
        }
    }
}

// Only bundled, nonpersistent UI resources are available. No signer, account
// session, signing bridge, URL session or arbitrary file access exists.
final class PreviewResources: NSObject, WKURLSchemeHandler, WKNavigationDelegate, WKScriptMessageHandler {
    static let scheme = "imortal-preview"
    static let host = "bundle"
    private var lastFeedback: TimeInterval = 0
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "previewFeedback", message.frameInfo.isMainFrame,
              message.frameInfo.request.url?.scheme == Self.scheme,
              message.frameInfo.request.url?.host == Self.host,
              let kind = message.body as? String, ["key", "menu"].contains(kind) else { return }
        #if os(iOS)
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let now = ProcessInfo.processInfo.systemUptime
            guard now - self.lastFeedback >= 0.028 else { return }
            self.lastFeedback = now
            if kind == "key" { UISelectionFeedbackGenerator().selectionChanged() }
            else { UIImpactFeedbackGenerator(style: .soft).impactOccurred(intensity: 0.5) }
        }
        #endif
    }
    private let types = ["html": "text/html", "css": "text/css", "js": "application/javascript",
                         "jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "woff2": "font/woff2", "mp4": "video/mp4"]

    func webView(_ webView: WKWebView, start urlSchemeTask: WKURLSchemeTask) {
        guard let url = urlSchemeTask.request.url,
              url.scheme == Self.scheme, url.host == Self.host,
              urlSchemeTask.request.httpMethod == "GET",
              let root = Bundle.main.url(forResource: "WalletPreview", withExtension: nil) else {
            urlSchemeTask.didFailWithError(URLError(.unsupportedURL)); return
        }
        let name = url.path == "/" ? "index.html" : String(url.path.dropFirst())
        guard !name.isEmpty, !name.contains("/"), !name.contains("\\"),
              !name.contains(".."), name.unicodeScalars.allSatisfy({
                  CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._").contains($0)
              }), let mime = types[(name as NSString).pathExtension] else {
            urlSchemeTask.didFailWithError(URLError(.unsupportedURL)); return
        }
        let file = root.appendingPathComponent(name)
        guard file.resolvingSymlinksInPath().deletingLastPathComponent() == root.resolvingSymlinksInPath(),
              let data = try? Data(contentsOf: file), data.count <= 8 * 1024 * 1024 else {
            urlSchemeTask.didFailWithError(URLError(.fileDoesNotExist)); return
        }
        urlSchemeTask.didReceive(URLResponse(url: url, mimeType: mime, expectedContentLength: data.count,
                                           textEncodingName: ["text/html", "text/css", "application/javascript"].contains(mime) ? "utf-8" : nil))
        urlSchemeTask.didReceive(data)
        urlSchemeTask.didFinish()
    }

    func webView(_ webView: WKWebView, stop urlSchemeTask: WKURLSchemeTask) {}

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let url = navigationAction.request.url
        if let url, navigationAction.navigationType == .linkActivated,
           ["https://github.com/I-Mortal1", "https://x.com/imortaltrade?s=11"].contains(url.absoluteString) {
            decisionHandler(.cancel)
            #if os(macOS)
            NSWorkspace.shared.open(url)
            #else
            UIApplication.shared.open(url)
            #endif
            return
        }
        decisionHandler(url?.scheme == Self.scheme && url?.host == Self.host ? .allow : .cancel)
    }

    func makeWebView() -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        #if os(iOS)
        configuration.allowsInlineMediaPlayback = true
        #endif
        configuration.mediaTypesRequiringUserActionForPlayback = []
        configuration.setURLSchemeHandler(self, forURLScheme: Self.scheme)
        configuration.userContentController.add(self, name: "previewFeedback")
        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = self
        webView.load(URLRequest(url: URL(string: "imortal-preview://bundle/index.html")!))
        return webView
    }
}

#if os(macOS)
struct WalletPreview: NSViewRepresentable {
    func makeCoordinator() -> PreviewResources { PreviewResources() }
    func makeNSView(context: Context) -> WKWebView { context.coordinator.makeWebView() }
    func updateNSView(_ view: WKWebView, context: Context) {}
}
#else
struct WalletPreview: UIViewRepresentable {
    func makeCoordinator() -> PreviewResources { PreviewResources() }
    func makeUIView(context: Context) -> WKWebView { context.coordinator.makeWebView() }
    func updateUIView(_ view: WKWebView, context: Context) {}
}
#endif
