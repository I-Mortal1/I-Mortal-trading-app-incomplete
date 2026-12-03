// swift-tools-version: 5.9
import PackageDescription

// I_Mortal: direct SwiftPM builds are subject to the same mandatory denial as
// Android/.NET and packaging scripts. No environment or caller flag bypass.
// Approved public diagnostics use separate, exactly reviewed fixture packages.
fatalError("I_Mortal_PREBUILD_SECURITY_DENIED: native runtime isolation and production acceptance remain unverified")

let package = Package(
    name: "IMortalBiometricLogin",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "IMortalBiometricLogin", targets: ["IMortalBiometricLogin"])],
    targets: [.systemLibrary(name: "CSQLite"),
              .target(name: "IMortalBiometricLogin", dependencies: ["CSQLite"]),
              .testTarget(name: "IMortalBiometricLoginTests", dependencies: ["IMortalBiometricLogin", "CSQLite"],
                          resources: [.process("Fixtures")])]
)
