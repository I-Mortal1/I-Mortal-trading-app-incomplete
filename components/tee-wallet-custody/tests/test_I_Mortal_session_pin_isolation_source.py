"""I_Mortal source-only public pin ownership parity, no signing/builds."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class PinIsolationSource(unittest.TestCase):
    def src(self,p):return (ROOT/p).read_text(encoding='utf-8')
    def test_android_private_pin_and_fresh_public_copy(self):
        s=self.src('components/android/src/main/kotlin/com/imortal/auth/NativeSessionStoreProfile.kt')
        self.assertIn('private val issuerBytes=pinnedIssuerSpki.clone()',s)
        self.assertIn('internal val issuer: ByteArray get() = issuerBytes.clone()',s)
        self.assertNotIn('internal val issuer=pinnedIssuerSpki.clone()',s)
    def test_windows_linux_private_digest_and_fresh_public_copy(self):
        s=self.src('components/native-session-storage/NativeStorageProfile.cs')
        self.assertIn('private readonly byte[] digest;',s)
        self.assertIn('internal byte[] Digest => digest.ToArray();',s)
        self.assertIn('digest = SHA256.HashData(',s)
        self.assertNotIn('internal byte[] Digest { get; }',s)
    def test_ios_macos_immutable_value_pins(self):
        s=self.src('components/apple/Sources/IMortalBiometricLogin/NativeSessionStoreProfile.swift')
        self.assertIn('let issuer: Data',s);self.assertIn('let digest: String',s)
        self.assertIn('let publicBytes = Data(pinnedIssuerSPKI)',s)
        self.assertNotIn('var issuer:',s)
if __name__=='__main__':unittest.main(verbosity=2)
