"""I_Mortal public parser/software checks; no GUI, signing or native build."""
from pathlib import Path
import importlib.util,json,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_json_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]

class JsonBoundary(unittest.TestCase):
    def test_duplicate_names(self):
        for wire in ('{"id":1,"id":2}', '{"id":1,"\\u0069d":2}', '{"x":[{"network":1,"network":2}]}'):
            with self.subTest(wire=wire),self.assertRaises(ValueError):host.parse_native_json(wire)
    def test_names_in_separate_objects_and_quoted_text(self):
        value={'x':[{'id':1},{'id':2}],'text':'"id":1,"id":2'}
        self.assertEqual(host.parse_native_json(json.dumps(value)),value)
    def test_nonstandard_constants_and_syntax(self):
        for wire in ('{"x":NaN}','{"x":Infinity}',"{'id':1}",'{"id":1,}', '{}{}'):
            with self.subTest(wire=wire),self.assertRaises(ValueError):host.parse_native_json(wire)
    def test_invalid_utf8(self):
        with self.assertRaises(UnicodeError):host.parse_native_json(b'{"id":"\xff"}')
    def test_excessive_nesting(self):
        with self.assertRaises(ValueError):host.parse_native_json('['*66+'0'+']'*66)
    def test_size_before_parsing(self):
        self.assertEqual(host.parse_native_json('{}',2),{})
        with self.assertRaises(ValueError):host.parse_native_json('{}',1)
    def test_raw_linux_calls_are_guarded(self):
        source=Path(host.__file__).read_text()
        self.assertIn('response = parse_native_json(line)',source)
        self.assertIn('envelope = parse_native_json(raw, 34000)',source)
        self.assertEqual(source.count('json.loads('),1)
    def test_windows_raw_call_sites_and_recursive_check(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        self.assertIn('Check(property.Value)',source)
        self.assertIn('Check(child)',source)
        self.assertIn('names.Add(property.Name)',source)
        self.assertIn('ParseRequest(message)',source)
        self.assertIn('ParseUnique(line)',source)
        self.assertEqual(source.count('JsonDocument.Parse('),1)
    def test_android_guards_before_normalization(self):
        source=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        self.assertIn('require(names.peekLast()?.add(reader.nextName()) == true)',source)
        self.assertIn('val request = NativeJsonBoundary.parse(raw, 32768)',source)
        self.assertIn('NativeSigningRoutePolicy.route(NativeJsonBoundary.parse(raw, 32768)',source)
        self.assertIn('NativeJsonBoundary.parse(raw, 262000)',source)
        self.assertLess(source.index('import java.util.UUID'),source.index('internal object NativeJsonBoundary'))
    def test_shared_apple_request_and_reply_guards(self):
        source=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('names.insert(name).inserted',source)
        self.assertIn('try NativeJsonBoundary.validate(bytes)',source)
        self.assertLess(source.index('try NativeJsonBoundary.validate(response)'),source.index('let reply = try JSONSerialization.jsonObject(with: response)'))
        self.assertIn('depth <= 64',source)

if __name__=='__main__':unittest.main()
