"""I_Mortal source-only legacy private-file denial; never inspect real config."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class LegacyOperatorFileSource(unittest.TestCase):
    def test_fixed_selector_denied_before_builder_without_legacy_file_loader(self):
        s=(ROOT/'components/account-authentication-host/Program.cs').read_text(encoding='utf-8')
        self.assertRegex(re.sub(r'//[^\n]*','',s),r'if \(Environment.GetEnvironmentVariable\("IMORTAL_ONECLAW_CONFIG"\) is \{ Length: > 0 \}\)\s*IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted\(\);\s*HostConfigurationAdmission.RequireAccepted\(\);\s*var builder = WebApplication.CreateBuilder\(args\);')
        self.assertNotIn('AddJsonFile(operatorSettings',s)
        self.assertNotIn('File.Exists(operatorSettings)',s)
        self.assertNotIn('File.GetAttributes(operatorSettings)',s)
        self.assertIn('builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 8192);',s)
if __name__=='__main__':unittest.main(verbosity=2)
