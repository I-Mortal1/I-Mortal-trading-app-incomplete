"""I_Mortal public wire-shape checks; no GUI, credentials or native build."""
from pathlib import Path
import importlib.util,re,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_shape_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
def request():return dict(channel='imortal.trading.v1',id='11111111-1111-4111-8111-111111111111',method='status')
class Shape(unittest.TestCase):
    def test_payloads_are_objects(self):
        for payload in (None,[],True,1,'status'):
            with self.subTest(payload=payload),self.assertRaises(ValueError):host.validate_trading_request(dict(request(),payload=payload))
    def test_malformed_and_unknown_fields(self):
        for value in (None,[],{},dict(request(),shell='sh'),dict(request(),method=['status']),dict(request(),id=1),dict(request(),method='shell'),dict(request(),id='bad')):
            with self.subTest(value=value),self.assertRaises(ValueError):host.validate_trading_request(value)
    def test_valid_optional_payload(self):
        for value in (request(),dict(request(),payload={})):
            self.assertEqual(host.validate_trading_request(value),value)
    def test_exchange_control_requests_reach_the_worker(self):
        for method in ('cex-link-existing', 'cex-link-status', 'agent-stoppable-connections',
                       'agent-trade-performance', 'agent-stop'):
            with self.subTest(method=method):
                value = dict(request(), method=method, payload={})
                self.assertEqual(host.validate_trading_request(value), value)
    def test_trading_method_rosters_match(self):
        definitions = (
            ('android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt', 'cex-link-existing'),
            ('apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift', 'private static let methods:'),
            ('local-trading-agent/src/native-worker.mjs', 'const methods=new Set('),
        )
        for path, marker in definitions:
            with self.subTest(path=path):
                source = (ROOT/'components'/path).read_text(encoding='utf-8')
                lines = [line for line in source.splitlines() if marker in line]
                self.assertEqual(len(lines), 1)
                self.assertEqual(host.TRADING_METHODS, set(re.findall(r"""['"]([a-z-]+)['"]""", lines[0])))
        browser = ROOT/'components/account-authentication-host/wwwroot/native-trading-bridge.mjs'
        source = browser.read_text(encoding='utf-8')
        roster = re.search(r'function nativeTradingRequest\(method,payload\)\{if\(!\[([^\]]+)\]\.includes\(method\)', source)
        self.assertIsNotNone(roster)
        self.assertEqual(host.TRADING_METHODS, set(re.findall(r"'([a-z-]+)'", roster.group(1))))
    def test_windows_ingress_and_worker_share_guard(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        program=(ROOT/'components/windows-device-host/Program.cs').read_text()
        self.assertIn('NativeWorker.ParseRequest(raw)',program)
        self.assertIn('root.TryGetProperty("payload",out var payload)&&payload.ValueKind!=JsonValueKind.Object',source)
        self.assertLess(source.index('using var parsed = ParseRequest(message)'),source.index('Process.Start(start)'))
    def test_android_checks_raw_types_before_route(self):
        source=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        self.assertIn('request.has("payload") && request.opt("payload") !is JSONObject',source)
        self.assertLess(source.index('request.opt("channel") !is String'),source.index('val payload = request.optJSONObject("payload")'))
    def test_shared_apple_payload_guard(self):
        source=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('(body["payload"] == nil || body["payload"] is [String: Any])',source)
if __name__=='__main__':unittest.main()
