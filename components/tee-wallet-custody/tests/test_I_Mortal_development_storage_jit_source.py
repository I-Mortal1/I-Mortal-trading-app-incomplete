"""I_Mortal source-only configured storage denial; no config/key/record reads."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class DevelopmentStorageJitSource(unittest.TestCase):
    def check(self,section,wrapper):
        s=(ROOT/'components/account-authentication-host/Program.cs').read_text(encoding='utf-8')
        pattern=r'var configuredKeys = builder.Configuration.GetSection\("'+section+r'"\).GetChildren\(\);\s*if \(!configuredKeys.Any\(child => child.Key is "EncryptionKey" or "StoragePath"\)\) return new '+wrapper+r'\(null\);\s*IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted\(\);\s*var encodedKey\s*=\s*builder.Configuration\["'+section+r':EncryptionKey"\];'
        self.assertRegex(s,pattern)
    def test_inference_before_configured_key_value(self):self.check('Inference','InferenceStorage')
    def test_transaction_history_before_configured_key_value(self):self.check('Transactions','TransactionStorage')
if __name__=='__main__':unittest.main(verbosity=2)
