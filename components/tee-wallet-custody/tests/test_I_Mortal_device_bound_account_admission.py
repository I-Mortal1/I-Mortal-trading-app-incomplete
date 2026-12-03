"""I_Mortal account admission SOURCE checks; no accounts/passwords/keys created."""
import re,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class DeviceBoundAccountAdmissionTests(unittest.TestCase):
    def source(self,name):return (ROOT/'components'/name).read_text(encoding='utf-8')
    def test_account_entry_denial_precedes_body_operations(self):
        source=self.source('account-authentication/DevelopmentEmailAuthentication.cs')
        for signature in ['public AccountSession? Login(string email, string password)','public AccountSession? Refresh(string refreshToken)','public ActiveAccountIdentity? AuthenticateCurrentSession(string refreshToken)','private AccountSession IssueSession(string email, string family, DateTimeOffset expiry)']:
            self.assertIn(signature+'\n    {\n        DeviceBoundAccountAdmission.RequireAccepted();',source)
    def test_browser_creation_and_authentication_deny_before_cookie_access(self):
        source=self.source('account-authentication-host/BrowserSessions.cs')
        for signature in ['public string Create(AccountSession account)','public BrowserAccount? Authenticate(string? cookie)']:
            self.assertIn(signature+'\n    {\n        DeviceBoundAccountAdmission.RequireAccepted();',source)
    def test_gate_has_no_runtime_override(self):
        source=re.sub(r'//[^\n]*','',self.source('account-authentication/DeviceBoundAccountAdmission.cs'))
        self.assertRegex(source,r'void RequireAccepted\(\)\s*\{\s*throw new DeviceBoundAccountUnavailableException\(\);\s*\}')
        for value in ['Environment.','Configuration','File.','Process.','return;']:self.assertNotIn(value,source)
    def test_host_returns_only_fixed_availability_code(self):
        source=self.source('account-authentication-host/Program.cs')
        body=source.split('catch (DeviceBoundAccountUnavailableException)',1)[1].split('catch (DeviceEnrollmentUnavailableException)',1)[0]
        self.assertIn('StatusCodes.Status503ServiceUnavailable',body)
        self.assertIn('new { code = "DEVICE_BOUND_ACCOUNT_UNAVAILABLE" }',body)
        self.assertNotIn('.Message',body)
    def test_logout_remains_ungated(self):
        for name,signature in [('account-authentication/DevelopmentEmailAuthentication.cs','public void Logout(string refreshToken)'),('account-authentication-host/BrowserSessions.cs','public void Logout(string? cookie)')]:
            body=self.source(name).split(signature,1)[1].split('\n    }',1)[0]
            self.assertNotIn('DeviceBoundAccountAdmission',body)
if __name__=='__main__':unittest.main(verbosity=2)
