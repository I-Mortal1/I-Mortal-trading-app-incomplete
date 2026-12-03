#error("I_Mortal_PREBUILD_SECURITY_DENIED")

import SwiftUI
import LocalAuthentication
import CryptoKit

/// Configuration diagnostics only: no enrollment, credential reads or key creation.
@main
@MainActor
struct IMortalDeviceTestApp: App {
    var body: some Scene { WindowGroup { DeviceTestView() } }
}

@MainActor
struct DeviceTestView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var diagnostic = BiometricDiagnostic()
    var body: some View {
        NavigationView {
            List {
                Section(header: Text("I-Mortal device preparation")) {
                    Text("Development test app. Registration, recovery and live signing are unavailable.")
                    Button("Check local capabilities") { diagnostic.inspect() }
                    Button("Test biometric prompt") { diagnostic.authenticate() }.disabled(diagnostic.checking || scenePhase != .active)
                    Text(diagnostic.result).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                }
                Section(header: Text("Connected UI demonstration")) {
                    Link("Open intro, account access and demo wallet", destination: URL(string: "https://imortal-mobile-wallet-review.stable-wolf-5541.chatgpt.site")!)
                    Text("This opens a public UI review in the browser. Enter no real credentials. It has no native enrollment or trading connection.")
                }
            }.navigationTitle("I-Mortal device test")
        }
        .onChange(of: scenePhase) { phase in
            // The biometric sheet itself can make a scene inactive. Cancel on
            // background, not on that transient biometric-sheet transition.
            if phase == .background { diagnostic.cancel() }
        }
        .onDisappear { diagnostic.cancel() }
    }
}

@MainActor
final class BiometricDiagnostic: ObservableObject {
    @Published private(set) var result = "Not checked"
    @Published private(set) var checking = false
    private var pendingContext: LAContext?
    private var generation = 0

    func cancel() {
        // Invalidate the generation first: invalidate() can invoke the reply.
        generation += 1
        let context = pendingContext
        pendingContext = nil
        checking = false
        context?.invalidate()
        result = "Check cancelled or screen backgrounded. No account was activated."
    }

    func inspect() {
        cancel()
        let context = LAContext()
        defer { context.invalidate() }
        var error: NSError?
        let biometric = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        #if targetEnvironment(simulator)
        let simulator = true
        #else
        let simulator = false
        #endif
        result = "biometric_available: \(biometric)\nsecure_enclave_available: \(SecureEnclave.isAvailable)\nsimulator: \(simulator)\nattestation_verified: false\nregistration_activated: false\nkeys_created: false"
    }
    func authenticate() {
        guard !checking else { return }
        generation += 1
        let started = generation
        checking = true
        let context = LAContext()
        pendingContext = context
        context.localizedFallbackTitle = ""
        context.touchIDAuthenticationAllowableReuseDuration = 0
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            pendingContext = nil
            context.invalidate()
            result = "Biometrics unavailable. Enrollment remains disabled."
            checking = false
            return
        }
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                               localizedReason: "Test I-Mortal biometric authentication. No key or account will be created.") { [weak self] success, _ in
            Task { @MainActor in
                // Resolve the context on its owning actor. The reply only
                // carries Sendable values across the callback boundary.
                guard let self, self.generation == started,
                      let context = self.pendingContext else { return }
                self.pendingContext = nil
                context.invalidate()
                self.checking = false
                self.result = "biometric_prompt_succeeded: \(success)\nattestation_verified: false\nregistration_activated: false\nkeys_created: false"
            }
        }
    }
}
