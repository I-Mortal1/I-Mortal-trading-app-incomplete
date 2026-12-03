"""I_Mortal public selection and decimal wire schema checks; no signing."""
from pathlib import Path
import importlib.util,re,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_selection_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
class Selection(unittest.TestCase):
    def test_bad_selections(self):
        for value in ({'signer':'forged'},{'accountId':'forged'},{'grant':{'mode':'live'}},{'mode':'unrestricted'},{'action':'stop'},{'tradeExpiry':'forever'},{'network':[]},{'network':''}):
            with self.subTest(value=value):self.assertFalse(host.signing_values_allowed('chat-agent-start',{'selection':value}))
    def test_decimal_lexemes(self):
        for amount in ('0','01','1e3','-1','1.1234567890123456789','\u0661','1\n','1\r','1\u2028','1\u2029'):
            with self.subTest(amount=amount):self.assertFalse(host.signing_values_allowed('chat-transaction-prepare',{'intent':{'action':'send','amount':amount}}))
    def test_valid_shapes(self):
        self.assertTrue(host.signing_values_allowed('chat-agent-start',{'selection':{'action': 'start', 'exchangeId': 'uniswap', 'network': 'Ethereum', 'mode': 'paper', 'tradeExpiry': '1h', 'market': 'ETH/USDC', 'limits': {'maxInputUnits': '1', 'maxTotalInputUnits': '10', 'maxSlippageBps': 50}}}))
        for amount in ('1','0.000000000000000001','999999999999999999999999.123456789012345678'):
            self.assertTrue(host.signing_values_allowed('chat-transaction-prepare',{'intent':dict(action='swap',amount=amount)}))
    def test_current_expiry_options_match_native_sources(self):
        source=(ROOT/'components/account-authentication-host/wwwroot/trade-expiry.mjs').read_text()
        tokens=re.findall(r"\['([^']+)',",source);self.assertEqual(len(tokens),13)
        for token in tokens:
            self.assertTrue(host.signing_values_allowed('chat-agent-start',{'selection':dict({'action': 'start', 'exchangeId': 'uniswap', 'network': 'Ethereum', 'mode': 'paper', 'tradeExpiry': '1h', 'market': 'ETH/USDC', 'limits': {'maxInputUnits': '1', 'maxTotalInputUnits': '10', 'maxSlippageBps': 50}}, tradeExpiry=token)}))
        for relative in ('components/windows-device-host/NativeWorker.cs','components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt','components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift'):
            native=(ROOT/relative).read_text()
            for token in tokens:self.assertIn('"'+token+'"',native)
    def test_windows_closed_selection_and_decimal_source(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        self.assertIn('"tradeExpiry","market","limits"',source)
        self.assertIn('(?:0|[1-9][0-9]{0,23})',source)
    def test_android_apple_closed_selection_sources(self):
        android=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('"tradeExpiry","market","limits"',android)
        self.assertIn('"tradeExpiry","market","limits"',apple)
        self.assertIn('(?:0|[1-9][0-9]{0,23})',android);self.assertIn('(?:0|[1-9][0-9]{0,23})',apple)
if __name__=='__main__':unittest.main()
