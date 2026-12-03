"""I_Mortal public reply-envelope checks; no GUI, credentials or native build."""
from pathlib import Path
import importlib.util,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_reply_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
def reply():return dict(channel='imortal.trading.v1',id='fixture',ok=True,result={})
class Reply(unittest.TestCase):
    def test_bad_envelopes(self):
        for value in (dict(reply(),ok=1),dict(reply(),error='FAILED'),dict(reply(),confirmed=True),dict(reply(),ok=False,error='FAILED'),dict(channel='imortal.trading.v1',id='fixture',ok=False,error='provider diagnostic'),dict(reply(),id='other'),dict(reply(),channel='other')):
            with self.subTest(value=value),self.assertRaises(ValueError):host.require_reply_envelope(value,'fixture')
    def test_valid_success_and_failure(self):
        for value in (reply(),dict(channel='imortal.trading.v1',id='fixture',ok=True),dict(channel='imortal.trading.v1',id='fixture',ok=False,error='NATIVE_HOST_INTEGRATION_REQUIRED')):
            host.require_reply_envelope(value,'fixture')
    def test_missing_boolean_and_error(self):
        for value in (dict(channel='imortal.trading.v1',id='fixture'),dict(channel='imortal.trading.v1',id='fixture',ok=False)):
            with self.assertRaises(ValueError):host.require_reply_envelope(value,'fixture')
    def test_windows_guard_before_public_policy(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        self.assertLess(source.index('NativeReplyPolicy.RequireEnvelope(reply.RootElement,id!)'),source.index('NativeReplyPolicy.RequirePublic(reply.RootElement)'))
        self.assertIn('kind!=JsonValueKind.True&&kind!=JsonValueKind.False',source)
    def test_android_boolean_and_envelope_guard(self):
        source=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        self.assertIn('root.opt("ok") is Boolean',source)
        self.assertIn('NativeReplyPolicy.requireEnvelope(it, id)',source)
    def test_apple_cfboolean_guard(self):
        source=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('CFGetTypeID(ok) == CFBooleanGetTypeID()',source)
        self.assertIn('NativeJsonBoundary.allowsReply(reply, id)',source)
if __name__=='__main__':unittest.main()
