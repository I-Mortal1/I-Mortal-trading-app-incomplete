"""I_Mortal source-only proof-retirement parity; not compiled/native acceptance."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
    def source(self,path):return (ROOT/path).read_text()
    def test_windows_linux_enrollment_denies_before_session_and_signer(self):
        s=self.source('components/native-device-session/EnrollmentProofPolicy.cs')
        b=s[s.index('public async Task<byte[]> ProveAsync'):];b=b[b.index('{')+1:]
        self.assertRegex(b,r'^\s*NativeSessionJitGate.RequireAccepted\(\);\s*NativeSessionJitGate.RequireRoleSeparatedAuthentication\(\);')
    def test_android_crypto_object_and_completion_keep_both_gates(self):
        s=self.source('components/android/src/main/kotlin/com/imortal/auth/NativeSessionRecipient.kt')
        for signature in ('fun cryptoObject(): BiometricPrompt.CryptoObject','fun complete(authenticatedSignature: Signature)'):
            # Only the signature Operation, not the independent storage cipher.
            start=s.index(signature,s.index('class Operation'))
            b=s[s.index('{',start)+1:]
            self.assertRegex(b,r'^\s*TreasuryJitSigningGate.requireAccepted\(\)\s*TreasuryJitSigningGate.requireRoleSeparatedAuthentication\(\)')
    def test_android_role_gate_always_throws(self):
        s=self.source('components/android/src/main/kotlin/com/imortal/auth/TreasuryJitSigningGate.kt')
        self.assertRegex(s,r'fun requireRoleSeparatedAuthentication\(\): Nothing\s*\{\s*throw IllegalStateException\("ROLE_SEPARATED_DEVICE_AUTH_REQUIRED"\)')
    def test_android_original_key_recipient_route_stays_retired(self):
        s=self.source('components/android/src/main/kotlin/com/imortal/auth/NativeSessionRecipient.kt')
        b=s[s.index('fun prepareProof('):];b=b[b.index('{')+1:b.index('    }')]
        self.assertIn('close()',b);self.assertIn('error("AUTHENTICATION_KEY_ROLE_ENROLLMENT_REQUIRED")',b)
        self.assertNotIn('key.',b)
    def test_ios_macos_original_key_recipient_route_stays_retired(self):
        s=self.source('components/apple/Sources/IMortalBiometricLogin/NativeSessionRecipient.swift')
        b=s[s.index('public func signRecipient('):];b=b[b.index('{')+1:b.index('    }')]
        self.assertIn('close()',b);self.assertIn('throw Failure.unavailable',b);self.assertNotIn('key.',b)
if __name__=='__main__':unittest.main()
