"""I_Mortal public signing-value shape tests; never signing approval."""
from pathlib import Path
import importlib.util,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_signing_values_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
ID='11111111-1111-4111-8111-111111111111'
class Values(unittest.TestCase):
    def test_bad_values(self):
        cases=[('chat-transaction-execute',{'requestId':[]}),('chat-transaction-execute',{'requestId':'bad'}),
               ('agent-start',{'connectionId':1}),('chat-agent-start',{'selection':[]}),
               ('chat-transaction-prepare',{'intent':{'action':'send','amount':1}}),
               ('chat-transaction-prepare',{'intent':{'action':'swap','network':{'name':'Ethereum'}}}),
               ('chat-transaction-prepare',{'intent':{'action':'send','recipient':''}}),
               ('chat-transaction-prepare',{'intent':{'action':'send','recipient':'x'*2049}})]
        for method,payload in cases:
            with self.subTest(method=method,payload=payload):
                self.assertFalse(host.signing_values_allowed(method,payload))
                with self.assertRaises(ValueError):host.validate_trading_request(dict(channel='imortal.trading.v1',id=ID,method=method,payload=payload))
    def test_valid_shapes(self):
        for method,payload in [('chat-transaction-execute',{'requestId':ID}),('agent-start',{'connectionId':ID}),('chat-agent-start',{'selection':{'action': 'start', 'exchangeId': 'uniswap', 'network': 'Ethereum', 'mode': 'paper', 'tradeExpiry': '1h', 'market': 'ETH/USDC', 'limits': {'maxInputUnits': '1', 'maxTotalInputUnits': '10', 'maxSlippageBps': 50}}}),('chat-transaction-prepare',{'intent':{'action':'send','amount':'1'}})]:
            self.assertTrue(host.signing_values_allowed(method,payload))
    def test_utf16_string_budget(self):
        self.assertTrue(host.signing_values_allowed('chat-transaction-prepare',{'intent':{'action':'send','recipient':'\U0001f600'*1024}}))
        self.assertFalse(host.signing_values_allowed('chat-transaction-prepare',{'intent':{'action':'send','recipient':'\U0001f600'*1025}}))
    def test_windows_guard_is_in_request_parser(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        self.assertIn('if(!SigningValuesAllowed(root))',source)
        self.assertIn('IsWireId(value.GetString())',source)
    def test_android_guard_precedes_route(self):
        source=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        self.assertLess(source.index('if (!NativeJsonBoundary.signingValuesAllowed(method, payload))'),source.index('if (!NativeSigningRoutePolicy.allows(method'))
        self.assertIn('item.length in 1..2048',source)
    def test_shared_apple_guard_precedes_route(self):
        source=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertLess(source.index('guard NativeJsonBoundary.signingValuesAllowed(method, payload)'),source.index('guard NativeSigningRoutePolicy.allows(method'))
        self.assertIn('(1...2048).contains(text.utf16.count)',source)
if __name__=='__main__':unittest.main()
