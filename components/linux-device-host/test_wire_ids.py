"""I_Mortal public UUID text and native-source checks; no keys or builds."""
from pathlib import Path
import importlib.util,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_wire_ids_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
ID='abcdefab-1234-4123-8123-abcdefabcdef'
ALIASES=[ID+tail for tail in ('\n','\r','\r\n','\t',' ','\u2028','\u2029')]+['{'+ID+'}','urn:uuid:'+ID,ID.replace('-',''),'a'*36]
class WireIds(unittest.TestCase):
    def test_aliases_are_denied(self):
        for value in ALIASES:
            with self.subTest(value=value):
                self.assertFalse(host.valid_wire_id(value))
                with self.assertRaises(ValueError):host.validate_trading_request(dict(channel='imortal.trading.v1',id=value,method='status'))
    def test_nested_ids_are_denied(self):
        for value in ALIASES:
            self.assertFalse(host.signing_values_allowed('chat-transaction-execute',{'requestId':value}))
            self.assertFalse(host.signing_values_allowed('agent-start',{'connectionId':value}))
    def test_valid_case_and_nonstrings(self):
        for value in (ID,ID.upper()):self.assertTrue(host.valid_wire_id(value))
        for value in (None,True,123,[],{}):self.assertFalse(host.valid_wire_id(value))
    def test_windows_all_id_sites_share_exact_guard(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        program=(ROOT/'components/windows-device-host/Program.cs').read_text()
        self.assertIn('value is { Length: 36 }&&Guid.TryParseExact',source)
        self.assertIn('!IsWireId(root.GetProperty("id").GetString())',source)
        self.assertIn('IsWireId(value.GetString())',source)
        self.assertIn('if (!NativeWorker.IsWireId(requestId)) return;',program)
    def test_android_shared_helper(self):
        source=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        self.assertIn('value.length == 36 && try',source)
        self.assertIn('value is String && isWireId(value)',source)
        self.assertIn('!NativeJsonBoundary.isWireId(id)',source)
    def test_shared_apple_helper(self):
        source=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('guard text.utf16.count == 36, let uuid = UUID(uuidString: text)',source)
        self.assertIn('return isWireId(text)',source)
        self.assertIn('NativeJsonBoundary.isWireId(id)',source)
if __name__=='__main__':unittest.main()
