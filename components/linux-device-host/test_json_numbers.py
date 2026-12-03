"""I_Mortal public finite-number and validation-order checks, no native build."""
from pathlib import Path
import importlib.util,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_number_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
class Numbers(unittest.TestCase):
    def test_overflow_is_denied(self):
        for value in ('1e400','-1e400','9e9999'):
            with self.subTest(value=value),self.assertRaises(ValueError):
                host.parse_native_json('{"payload":{"value":'+value+'}}')
    def test_finite_and_numeric_text_preserved(self):
        self.assertEqual(host.parse_native_json('{"x":[0,-1,1e200,0.25],"text":"1e400"}'),{'x':[0,-1,1e200,.25],'text':'1e400'})
    def test_windows_number_guard(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        self.assertIn('value.TryGetDouble(out var number)',source)
        self.assertIn('double.IsFinite(number)',source)
    def test_windows_validates_before_launch(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        self.assertLess(source.index('using var parsed = ParseRequest(message)'),source.index('Process.Start(start)'))
    def test_android_number_guard(self):
        source=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        self.assertIn('reader.nextString().toDouble().isFinite()',source)
    def test_shared_apple_number_guard(self):
        source=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('let number = Double(text), number.isFinite',source)
if __name__=='__main__':unittest.main()
