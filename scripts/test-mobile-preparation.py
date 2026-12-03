#!/usr/bin/env python3
"""Bounded source checks, not a mobile build or hardware security verification."""
import json
import plistlib
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def source(path):
    return (ROOT / path).read_text(encoding="utf-8")


class MobilePreparation(unittest.TestCase):
    def test_android_diagnostic_is_debug_only_and_blocks_backup_cleartext(self):
        config = source("components/android/device-test/build.gradle.kts")
        self.assertIn('selector().withBuildType("release")', config)
        self.assertIn("it.enable = false", config)
        self.assertIn('include(":device-test")', source("components/android/settings.gradle.kts"))
        manifest = ET.fromstring(source("components/android/device-test/src/main/AndroidManifest.xml"))
        app = manifest.find("application")
        android = "{http://schemas.android.com/apk/res/android}"
        self.assertEqual(app.get(android + "allowBackup"), "false")
        self.assertEqual(app.get(android + "usesCleartextTraffic"), "false")

    def test_android_excludes_all_backup_and_transfer_domains(self):
        rules = ET.fromstring(source("components/android/device-test/src/main/res/xml/no_data_extraction.xml"))
        required = {"file", "database", "sharedpref", "external", "root", "device_file",
                    "device_database", "device_sharedpref", "device_root"}
        for mode in ("cloud-backup", "device-transfer"):
            section = rules.find(mode)
            self.assertIsNotNone(section)
            self.assertEqual({e.get("domain") for e in section.findall("exclude")}, required)
            self.assertTrue(all(e.get("path") == "." for e in section.findall("exclude")))
        self.assertIn('android:dataExtractionRules="@xml/no_data_extraction"', source("components/android/device-test/src/main/AndroidManifest.xml"))

    def test_old_android_ui_does_not_pull_in_owner_key_library(self):
        config = source("components/android/device-test/build.gradle.kts")
        self.assertIn("minSdk = 23", config)
        self.assertIn('implementation(project(":web-host"))', config)
        self.assertNotIn('implementation(project(":"))', config)
        self.assertIn("minSdk = 30", source("components/android/build.gradle.kts"))
        web = source("components/android/web-host/build.gradle.kts")
        self.assertIn("minSdk = 23", web)
        self.assertNotIn('project(":"', web)

    def test_android_diagnostic_has_no_enrollment_or_secret_operations(self):
        code = source("components/android/device-test/src/main/kotlin/com/imortal/devicetest/DeviceTestActivity.kt")
        for forbidden in ["createForAuthorizedRegistration(", "KeyPairGenerator", "preparePossessionProof(",
                          "BiometricCredentialStore", "KeyStore.getInstance", "setDeviceCredentialAllowed(true)"]:
            self.assertNotIn(forbidden, code)
        self.assertIn("WindowManager.LayoutParams.FLAG_SECURE", code)
        self.assertIn("prompt?.cancelAuthentication()", code)
        self.assertIn('.put("registration_activated", false)', code)
        self.assertIn('.put("native_attestation_verified", false)', code)
        self.assertIn("does not sign or unlock a wallet", code)
        self.assertIn("No live accounts, wallet keys or trading", code)
        self.assertIn('NativeTradingWebView(view, "https://imortal-mobile-wallet-review.stable-wolf-5541.chatgpt.site")', code)
        self.assertNotIn("backend =", code)

    def test_android_registration_requires_hardware_and_fresh_biometrics(self):
        code = source("components/android/src/main/kotlin/com/imortal/auth/RegistrationDeviceKey.kt")
        for required in ["AndroidKeyStore", ".setIsStrongBoxBacked(true)",
                         ".setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)",
                         ".setAttestationChallenge(attestationChallenge.clone())",
                         "attestationChallenge.size == 32", "!store.containsAlias(alias)"]:
            self.assertIn(required, code)
        self.assertNotIn("pair.private.encoded", code)

    def test_apple_registration_is_device_only_and_biometric_bound(self):
        code = source("components/apple/Sources/IMortalBiometricLogin/RegistrationDeviceKey.swift")
        for required in ["kSecAttrTokenIDSecureEnclave", "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
                         ".biometryCurrentSet", "throw Failure.existingKey", "context.invalidate()"]:
            self.assertIn(required, code)
        self.assertIn("SecKeyCopyExternalRepresentation(publicKey", code)
        self.assertNotIn("SecKeyCopyExternalRepresentation(key,", code)

    def test_enrollment_reserves_identity_without_broad_failure_deletion(self):
        android = source("components/android/src/main/kotlin/com/imortal/auth/RegistrationDeviceKey.kt")
        for required in ["StandardOpenOption.CREATE_NEW", "LinkOption.NOFOLLOW_LINKS", "noBackupFilesDir", "enrollmentContext ?: error"]:
            self.assertIn(required, android)
        self.assertNotIn("deleteEntry", android)
        self.assertLess(android.index("StandardOpenOption.CREATE_NEW"), android.index("generator.generateKeyPair()"))
        apple = source("components/apple/Sources/IMortalBiometricLogin/RegistrationDeviceKey.swift")
        self.assertLess(apple.index("SecItemAdd(reservation"), apple.index("SecKeyCreateRandomKey"))
        self.assertIn("errSecDuplicateItem", apple)
        self.assertNotIn("SecItemDelete", apple)

    def test_approval_enrollment_also_reserves_and_never_broadly_deletes(self):
        android = source("components/android/src/main/kotlin/com/imortal/auth/TransactionApprovalKey.kt")
        apple = source("components/apple/Sources/IMortalBiometricLogin/TransactionApprovalKey.swift")
        self.assertIn("StandardOpenOption.CREATE_NEW", android)
        self.assertIn("enrollmentContext ?: error", android)
        self.assertNotIn("deleteEntry", android)
        self.assertLess(apple.index("SecItemAdd(reservation"), apple.index("SecKeyCreateRandomKey"))
        self.assertNotIn("SecItemDelete", apple)

    def test_ios_diagnostic_has_no_key_creation_or_account_transport(self):
        code = source("components/apple/DeviceTestApp/IMortalDeviceTestApp.swift")
        for forbidden in ["SecKeyCreateRandomKey", "createForAuthorizedRegistration(",
                          "URLSession", "SecItemCopyMatching", "getCredential("]:
            self.assertNotIn(forbidden, code)
        self.assertIn(".deviceOwnerAuthenticationWithBiometrics", code)
        self.assertIn('context.localizedFallbackTitle = ""', code)
        self.assertIn("registration_activated: false", code)
        self.assertIn("keys_created: false", code)
        self.assertIn("https://imortal-mobile-wallet-review.stable-wolf-5541.chatgpt.site", code)

    def test_ios_usage_description_and_no_transport_exception(self):
        with (ROOT / "components/apple/DeviceTestApp/Info.plist").open("rb") as file:
            info = plistlib.load(file)
        self.assertTrue(info["NSFaceIDUsageDescription"])
        self.assertFalse(info.get("NSAppTransportSecurity", {}).get("NSAllowsArbitraryLoads", False))


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(MobilePreparation))
    report = {
        "scope": "bounded-mobile-source-preparation-checks-only",
        "tests_run": result.testsRun,
        "passed": result.wasSuccessful(),
        "android_build_verified": False,
        "ios_build_verified": False,
        "real_device_tested": False,
        "hardware_attestation_verified": False,
        "registration_activated": False,
        "keys_created": False,
    }
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if result.wasSuccessful() else 1)
