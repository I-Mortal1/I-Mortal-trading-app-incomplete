"""I_Mortal shared host credential preflight SOURCE check, no config/secret reads."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class DevelopmentOneClawSource(unittest.TestCase):
    def test_agent_signer_denies_before_legacy_credential_route(self):
        s=(ROOT/'components/local-trading-agent/src/oneclaw-evm-signer.mjs').read_text(encoding='utf-8')
        self.assertRegex(s,r'async sign\(args\)\{\s*requireAcceptedTreasuryJitSigning\(\);\s*try\{return await this\.#sign\(args\);')
        self.assertIn("from './treasury-jit-signing.mjs'",s)
        gate=(ROOT/'components/local-trading-agent/src/treasury-jit-signing.mjs').read_text(encoding='utf-8')
        self.assertIn("export {requireAcceptedTreasuryJitSigning} from '../../account-authentication-host/wwwroot/signing-jit-gate.mjs';",gate)
    def test_enabled_path_denies_before_connection_store_or_platform_credential(self):
        s=(ROOT/'components/account-authentication-host/Program.cs').read_text(encoding='utf-8')
        self.assertRegex(s,r'if \(!config.GetValue<bool>\("Enabled"\)\) return new OneClawStorage\(null\);\s*IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted\(\);\s*var root = Path.GetFullPath\(Required\("OneClaw:StoragePath"\)\);')
        start=s.index('var config = builder.Configuration.GetSection("OneClaw")');end=s.index('// No issuer key',start);factory=s[start:end]
        for name in ['OneClaw:StorageKey','OneClaw:PlatformKey']:
            self.assertLess(factory.index('NativeSessionJitGate.RequireAccepted();'),factory.index('Required("'+name+'")'))
if __name__=='__main__':unittest.main(verbosity=2)
