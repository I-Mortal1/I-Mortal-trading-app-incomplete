"""I_Mortal source regression checks while native builds remain forbidden.
These inspect guard order only and do not establish compiled/native behavior.
"""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
    def source(self,path):return (ROOT/path).read_text()
    def body(self,source,name):
        start=source.index(name+'(');start=source.index('{',start)
        return source[start+1:]
    def test_jit_gate_remains_unconditional(self):
        s=self.source('components/native-device-session/NativeSessionJitGate.cs')
        self.assertRegex(s,r'RequireAccepted\(\)\s*=>\s*throw new InvalidOperationException\("TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED"\)')
    def test_separate_retirement_gate_is_unconditional(self):
        s=self.source('components/native-device-session/NativeSessionJitGate.cs')
        self.assertRegex(s,r'RequireRoleSeparatedAuthentication\(\)\s*=>\s*throw new InvalidOperationException\("ROLE_SEPARATED_DEVICE_AUTH_REQUIRED"\)')
    def test_server_challenge_and_completion_retire_before_work(self):
        s=self.source('components/native-device-session-server/NativeDeviceSessionIssuer.cs')
        for name in ('ChallengeAsync','CompleteAsync'):
            b=self.body(s,name)
            self.assertRegex(b,r'^\s*NativeSessionJitGate.RequireAccepted\(\);\s*NativeSessionJitGate.RequireRoleSeparatedAuthentication\(\);')
    def test_private_sign_helper_cannot_bypass_retirement(self):
        s=self.source('components/native-device-session-server/NativeDeviceSessionIssuer.cs')
        b=s[s.index('private async Task<SignedNativeMessage> Signed'):];b=b[b.index('{')+1:]
        self.assertRegex(b,r'^\s*NativeSessionJitGate.RequireRoleSeparatedAuthentication\(\);')
    def test_shared_windows_linux_client_denies_before_unlock_or_network(self):
        s=self.source('components/native-device-session/NativeAccountSessionClient.cs');b=self.body(s,'AuthenticateAsync')
        self.assertRegex(b,r'^\s*NativeSessionJitGate.RequireAccepted\(\);\s*NativeSessionJitGate.RequireRoleSeparatedAuthentication\(\);')
    def test_public_candidate_is_still_not_authority(self):
        s=self.source('components/native-device-session-server/AuthenticationBindingReview.cs')
        self.assertIn('unverified-authentication-binding-review',s)
        self.assertNotIn('NativeDeviceSessionIssuer(',s)
if __name__=='__main__':unittest.main()
