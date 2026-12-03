"""I_Mortal host admission SOURCE checks; no .NET execution or key generation."""
from pathlib import Path
import re,unittest
ROOT=Path(__file__).resolve().parents[3]
HOST=ROOT/'components/account-authentication-host'
class HostAdmissionTests(unittest.TestCase):
    def test_admission_precedes_first_builder(self):
        source=(HOST/'Program.cs').read_text(encoding='utf-8')
        self.assertEqual(source.count('HostConfigurationAdmission.RequireAccepted();'),1)
        self.assertLess(source.index('HostConfigurationAdmission.RequireAccepted();'),source.index('WebApplication.CreateBuilder('))
    def test_gate_is_unconditional_fixed_denial(self):
        source=(HOST/'HostConfigurationAdmission.cs').read_text(encoding='utf-8')
        source=re.sub(r'//[^\n]*','',source)
        self.assertRegex(source,r'void RequireAccepted\(\)\s*\{\s*throw new InvalidOperationException\("HOST_CONFIGURATION_ADMISSION_REQUIRED"\);\s*\}')
        for value in ['Environment.','Configuration[','File.','Process.','Console.','return;']:self.assertNotIn(value,source)
    def test_default_sdk_includes_gate_without_conditional_compile(self):
        source=(HOST/'IMortal.AccountAuthentication.Host.csproj').read_text(encoding='utf-8')
        self.assertNotIn('EnableDefaultCompileItems',source)
        self.assertNotIn('Compile Remove=',source)
        self.assertNotIn('#if',(HOST/'HostConfigurationAdmission.cs').read_text(encoding='utf-8'))
if __name__=='__main__':unittest.main(verbosity=2)
