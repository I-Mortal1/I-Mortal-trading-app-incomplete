"""I_Mortal fixed public error code checks; no credentials or native build."""
from pathlib import Path
import importlib.util,json,re,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_error_catalog_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
def reply(code):return dict(channel='imortal.trading.v1',id='fixture',ok=False,error=code)
class Catalog(unittest.TestCase):
    def test_unknown_diagnostics_are_denied(self):
        for code in ('UNREVIEWED_PROVIDER_DIAGNOSTIC','UNREVIEWED_UPPERCASE_VALUE','provider text'):
            with self.subTest(code=code),self.assertRaises(ValueError):host.require_reply_envelope(reply(code),'fixture')
    def test_every_current_catalog_code_is_valid(self):
        self.assertIsInstance(host._TRADING_PUBLIC_ERROR_CODES,frozenset)
        self.assertGreater(len(host._TRADING_PUBLIC_ERROR_CODES),100)
        for code in host._TRADING_PUBLIC_ERROR_CODES:host.require_reply_envelope(reply(code),'fixture')
    def test_canonical_module_matches_python(self):
        source=(ROOT/'components/account-authentication-host/wwwroot/trading-public-errors.mjs').read_text()
        codes=json.loads(re.search(r'Object.freeze\((\[.*?\])\);',source,re.S).group(1))
        self.assertEqual(len(codes),len(set(codes)));self.assertEqual(set(codes),host._TRADING_PUBLIC_ERROR_CODES)
    def test_other_native_catalogs_are_exact(self):
        for relative in ('components/windows-device-host/NativeWorker.cs','components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt','components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift'):
            source=(ROOT/relative).read_text();block=source.split('I_Mortal public error catalog BEGIN')[1].split('I_Mortal public error catalog END')[0]
            codes=re.findall(r'"([A-Z][A-Z0-9_]*)"',block)
            self.assertEqual(len(codes),len(set(codes)));self.assertEqual(set(codes),host._TRADING_PUBLIC_ERROR_CODES)
    def test_native_consumers_check_membership(self):
        windows=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        android=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('!PublicErrorCodes.Contains(code)',windows);self.assertIn('error in publicErrorCodes',android);self.assertIn('publicErrorCodes.contains(code)',apple)
    def test_current_ui_codes_remain_covered(self):
        source=(ROOT/'components/account-authentication-host/wwwroot/native-trading-bridge.mjs').read_text()
        block=source.split('export const connectionMessages=Object.freeze({')[1].split('\n});')[0]
        codes=set(re.findall(r"^\s*['\"]?([A-Z][A-Z0-9_]*)['\"]?\s*:",block,re.M))
        self.assertGreater(len(codes),100);self.assertTrue(codes <= host._TRADING_PUBLIC_ERROR_CODES)
if __name__=='__main__':unittest.main()
