"""I_Mortal synthetic session egress checks; no session minting, keys or builds."""
from pathlib import Path
import importlib.util,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_session_egress_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
class Egress(unittest.TestCase):
    def test_session_field_and_aliases(self):
        for key in ('tradingSession','providerTradingSession','provider_trading_session'):
            with self.subTest(key=key),self.assertRaises(ValueError):host.require_public_reply({'result':{key:'SYNTHETIC_NOT_A_REAL_SESSION'}})
    def test_session_format_under_unrelated_field(self):
        for text in ('trade_'+'0'*64,'prefix TRADE_'+'A'*64+' suffix'):
            with self.assertRaises(ValueError):host.require_public_reply({'note':text})
    def test_public_grant_and_fingerprint(self):
        host.require_public_reply({'grantId':'11111111-1111-4111-8111-111111111111','scope':'trade-only','appLoginAllowed':False,'keyFingerprint':'a'*64})
    def test_all_native_field_and_format_guards(self):
        for relative in ('components/windows-device-host/NativeWorker.cs','components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt','components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift'):
            source=(ROOT/relative).read_text()
            self.assertIn('"tradingsession"',source);self.assertIn('sessiontoken|tradingsession|credentials',source);self.assertIn('trade_[a-f0-9]{64}',source)
    def test_native_format_guards_are_called(self):
        windows=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        android=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('TradingSession.IsMatch(text)',windows);self.assertIn('tradingSession.containsMatchIn(text)',android);self.assertIn('tradingSession.firstMatch(in: text',apple)
    def test_model_completion_has_no_minting_call(self):
        source=(ROOT/'components/local-trading-agent/src/agent-trading-bridge.mjs').read_text()
        block=source.split("if(message.method==='trading-session-complete')")[1].split('const session=await getSession()')[0]
        self.assertIn("throw Error('TRADING_AUTHORIZATION_REQUIRED')",block)
        self.assertNotIn('service.completeTradingAgentSession(',block)
        begin=source.split("if(message.method==='trading-session-begin')")[1].split("if(message.method==='trading-session-complete')")[0]
        self.assertIn("throw Error('TRADING_AUTHORIZATION_REQUIRED')",begin)
        self.assertNotIn('service.beginTradingAgentSession(',begin)
if __name__=='__main__':unittest.main()
