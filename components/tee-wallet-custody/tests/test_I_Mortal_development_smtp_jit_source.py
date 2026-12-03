"""I_Mortal source-only SMTP resolution denial; no credentials or email."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class DevelopmentSmtpJitSource(unittest.TestCase):
    def test_lazy_sender_denies_before_any_smtp_credential_retrieval(self):
        s=(ROOT/'components/account-authentication-host/Program.cs').read_text(encoding='utf-8')
        self.assertRegex(s,r'AddSingleton<IVerificationEmailSender>\(_ => \{\s*IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted\(\);\s*return new SmtpVerificationEmailSender\(')
        self.assertNotIn('AddSingleton<IVerificationEmailSender>(new SmtpVerificationEmailSender(',s)
        start=s.index('builder.Services.AddSingleton<IVerificationEmailSender>');end=s.index('builder.Services.AddSingleton<DevelopmentEmailAuthentication>',start);factory=s[start:end]
        for name in ['Smtp:Host','Smtp:Port','Smtp:From','Smtp:Username','Smtp:Password']:
            self.assertLess(factory.index('NativeSessionJitGate.RequireAccepted();'),factory.index('Required("'+name+'")'))
if __name__=='__main__':unittest.main(verbosity=2)
