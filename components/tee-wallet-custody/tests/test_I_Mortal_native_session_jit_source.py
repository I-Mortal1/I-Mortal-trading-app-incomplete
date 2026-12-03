"""I_Mortal session source-only guards; no native build or live sessions."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class NativeSessionJitSource(unittest.TestCase):
    def src(self,p):return (ROOT/p).read_text(encoding='utf-8')
    def test_shared_desktop_enrollment_before_session_or_nonce(self):
        self.assertRegex(self.src('components/native-device-session/EnrollmentProofPolicy.cs'),r'CancellationToken cancellationToken=default\)\s*\{\s*NativeSessionJitGate.RequireAccepted\(\);')
    def test_retired_windows_registration_signer_denies_before_key_use(self):
        source=self.src('components/windows-device-host/WindowsSessionRequestSigner.cs')
        method=source.split('public static Task<byte[]> SignAsync(',1)[1].split('\n    }',1)[0]
        self.assertIn('throw new InvalidOperationException("AUTHENTICATION_KEY_ROLE_ENROLLMENT_REQUIRED")',method)
        self.assertNotIn('request.',method)
        self.assertNotIn('NativeSessionJitGate.RequireAccepted()',method)
    def test_server_signer_unavailable_and_sign_denied(self):
        s=self.src('components/native-device-session-server/ProvisionedNativeSessionSigner.cs')
        self.assertIn('public bool IsAvailable=>false;',s)
        self.assertRegex(s,r'SignAsync\([^\n]+\)\s*\{\s*NativeSessionJitGate.RequireAccepted\(\);')
        self.assertIn('throw new InvalidOperationException("TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED")',self.src('components/native-device-session/NativeSessionJitGate.cs'))
    def test_server_issuance_before_authentication_or_reservation(self):
        s=self.src('components/native-device-session-server/NativeDeviceSessionIssuer.cs')
        for name in ['ChallengeAsync','CompleteAsync']:self.assertRegex(s,name+r'\([^\n]+\)\s*\{\s*NativeSessionJitGate.RequireAccepted\(\);')
    def test_android_signing_prompt_and_completion_before_state_change(self):
        s=self.src('components/android/src/main/kotlin/com/imortal/auth/NativeSessionRecipient.kt')
        for name in ['cryptoObject','complete']:self.assertRegex(s,r'fun '+name+r'\([^\n]*\): [^\n]+ \{\s*TreasuryJitSigningGate.requireAccepted\(\)')
    def test_retired_apple_recipient_denies_before_key_use(self):
        source=self.src('components/apple/Sources/IMortalBiometricLogin/NativeSessionRecipient.swift')
        method=source.split('public func signRecipient(',1)[1].split('\n    }',1)[0]
        self.assertIn('close()',method)
        self.assertIn('throw Failure.unavailable',method)
        self.assertNotIn('key.',method)
        self.assertNotIn('TreasuryJitSigningGate.requireAccepted()',method)
if __name__=='__main__':unittest.main(verbosity=2)
