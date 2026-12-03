"""I_Mortal source-only native auth denial before credential access."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class NativeAuthPreflightSource(unittest.TestCase):
    def src(self,p):return (ROOT/p).read_text(encoding='utf-8')
    def test_windows_linux_auth_before_linked_token_store_unlock_or_refresh(self):
        s=self.src('components/native-device-session/NativeAccountSessionClient.cs')
        self.assertRegex(s,r'signWithRegisteredHardware,CancellationToken ct=default\)\s*\{\s*NativeSessionJitGate.RequireAccepted\(\);\s*using var linked=')
    def test_android_existing_signing_completion_still_denied(self):
        s=self.src('components/android/src/main/kotlin/com/imortal/auth/NativeSessionRecipient.kt')
        self.assertRegex(s,r'fun complete\(authenticatedSignature: Signature\): ByteArray \{\s*TreasuryJitSigningGate.requireAccepted\(\)')
    def test_ios_macos_existing_recipient_signing_still_denied(self):
        s=self.src('components/apple/Sources/IMortalBiometricLogin/NativeSessionRecipient.swift')
        self.assertRegex(s,r'func signRecipient\([^\n]+\) throws -> Data \{\s*try TreasuryJitSigningGate.requireAccepted\(\)')
if __name__=='__main__':unittest.main(verbosity=2)
