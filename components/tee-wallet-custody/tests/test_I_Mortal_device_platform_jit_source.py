"""I_Mortal source-only five-platform device denial; no native build/signing."""
from pathlib import Path
import re,unittest
ROOT=Path(__file__).resolve().parents[3]
class PlatformDeviceJitSource(unittest.TestCase):
    def src(self,rel):return (ROOT/rel).read_text(encoding='utf-8')
    def test_windows_original_key_signing_permanently_forbidden(self):
        s=self.src('components/desktop-device-keys/WindowsTpmRegistrationKey.cs')
        start=s.index('public byte[] ProvePossession(');body=s.index('{',start);end=s.index('}',body)
        content=re.sub(r'//[^\n]*','',s[body+1:end]).strip()
        self.assertEqual(content,'throw new InvalidOperationException("ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN");')
        self.assertNotIn('SignData(',s);self.assertNotIn('SignHash(',s)
    def test_linux_original_key_both_legacy_routes_permanently_forbidden(self):
        s=self.src('components/desktop-device-keys/LinuxTpmRegistrationKey.cs')
        for method in ('ProvePossessionAsync','ProveBoundPossessionAsync'):
            self.assertRegex(s,r'public Task<byte\[\]> '+method+r'\([^;{}]+\)\s*=> Task.FromException<byte\[\]>\(new InvalidOperationException\("ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN"\)\);')
        self.assertNotIn('tpm2_sign',s)
    def test_android_original_and_recipient_signing_permanently_forbidden(self):
        s=self.src('components/android/src/main/kotlin/com/imortal/auth/RegistrationDeviceKey.kt')
        for method in ('preparePossessionProof','prepareRecipientProof'):
            self.assertRegex(s,r'fun '+method+r'\(\): Signature =\s*error\("ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN"\)')
        self.assertNotIn('Signature.getInstance(',s)
    def test_android_separate_approval_still_denied_before_key_use(self):
        s=self.src('components/android/src/main/kotlin/com/imortal/auth/TransactionApprovalKey.kt')
        self.assertEqual(len(re.findall(r'Signature.getInstance\("SHA256withECDSA"\).apply \{\s*TreasuryJitSigningGate.requireAccepted\(\)',s)),1)
    def test_ios_and_macos_original_and_recipient_signing_permanently_forbidden(self):
        s=self.src('components/apple/Sources/IMortalBiometricLogin/RegistrationDeviceKey.swift')
        for method in ('provePossession','proveRecipientPossession'):
            start=s.index('func '+method+'(');body=s.index(' throws -> Data {',start);end=s.index('}',body)
            self.assertEqual(s[body+len(' throws -> Data {'):end].strip(),'throw Failure.originalRegistrationSigningForbidden')
        self.assertNotIn('SecKeyCreateSignature(',s)
    def test_ios_and_macos_separate_approval_still_denied_before_keychain(self):
        s=self.src('components/apple/Sources/IMortalBiometricLogin/TransactionApprovalKey.swift')
        start=s.index('private func signChallenge(');body=s.index(' throws -> Data {',start)
        self.assertTrue(s[body+len(' throws -> Data {'):].lstrip().startswith('try TreasuryJitSigningGate.requireAccepted()'))
    def test_all_native_helpers_unconditionally_throw(self):
        for rel,code in [('components/desktop-device-keys/TreasuryJitSigningGate.cs','throw new InvalidOperationException("TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED")'),('components/android/src/main/kotlin/com/imortal/auth/TreasuryJitSigningGate.kt','throw IllegalStateException("TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED")'),('components/apple/Sources/IMortalBiometricLogin/TreasuryJitSigningGate.swift','throw Denied.acceptanceRequired')]:
            s=self.src(rel);self.assertIn(code,s);self.assertNotIn('return true',s.lower());self.assertNotIn('#if',s)
    def test_apple_common_target_and_sdk_cs_inclusion(self):
        self.assertIn('.iOS(.v15), .macOS(.v12)',self.src('components/apple/Package.swift'))
        self.assertIn('Sdk="Microsoft.NET.Sdk"',self.src('components/desktop-device-keys/IMortal.DeviceKeys.csproj'))
if __name__=='__main__':unittest.main(verbosity=2)
