"""I_Mortal scoped readiness/status checks; no device proof, keys or builds."""
from pathlib import Path
import importlib.util,unittest
spec=importlib.util.spec_from_file_location('I_Mortal_readiness_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
ROOT=Path(__file__).resolve().parents[2]
ID='11111111-1111-4111-8111-111111111111'
def enrollment():return dict(ownerDeviceId='device',deviceAuthenticated=True,paperReady=True,liveEnrollmentReady=True,liveAuthorized=False,expiresAt=1000)
def row():return dict(connectionId=ID,exchangeId='uniswap',network='Ethereum',market='ETH/USDC',tradeExpiry='1h',mode='paper',expiresAt=1000,connected=False)
class Results(unittest.TestCase):
    def test_enrollment_shape(self):
        self.assertTrue(host.allows_trading_result('enroll',enrollment()))
        for changes in (dict(diagnostic='SYNTHETIC_PUBLIC_DIAGNOSTIC'),dict(liveAuthorized=True),dict(deviceAuthenticated=1),dict(expiresAt='1000')):
            self.assertFalse(host.allows_trading_result('enroll',dict(enrollment(),**changes)))
    def test_owner_status_shape(self):
        self.assertTrue(host.allows_trading_result('status',[row()]))
        for changes in (dict(debug='SYNTHETIC_PUBLIC_DIAGNOSTIC'),dict(connected=True),dict(connected=1),dict(expiresAt=True)):
            self.assertFalse(host.allows_trading_result('status',[dict(row(),**changes)]))
    def test_agent_status_authority_flags(self):
        value=dict(connectionId=ID,exchangeId='uniswap',mode='live',expiresAt=1000,connected=True,tradingAuthorized=True,appLoginAllowed=False)
        self.assertTrue(host.allows_trading_result('status',[value]))
        self.assertFalse(host.allows_trading_result('status',[dict(value,appLoginAllowed=True)]))
        self.assertFalse(host.allows_trading_result('status',[dict(value,tradingAuthorized=1)]))
    def test_array_and_time_limits(self):
        self.assertTrue(host.allows_trading_result('status',[row() for _ in range(100)]))
        self.assertFalse(host.allows_trading_result('status',[row() for _ in range(101)]))
        self.assertFalse(host.allows_trading_result('status',{}))
        for value in (True,0,-1,1.5,9007199254740992,float('inf')):
            self.assertFalse(host.allows_trading_result('enroll',dict(enrollment(),expiresAt=value)))
    def test_linux_worker_wiring(self):
        source=Path(host.__file__).read_text()
        self.assertIn("response['ok'] and not allows_trading_result(message.get('method'), response.get('result'))",source)
    def test_windows_method_bound_guard(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text()
        self.assertIn('NativeReplyPolicy.RequireResult(reply.RootElement,parsed.RootElement.GetProperty("method").GetString()!)',source)
        self.assertIn('result.GetArrayLength()>100',source)
    def test_android_method_bound_guard(self):
        source=(ROOT/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        self.assertIn('NativeReplyPolicy.requireResult(it, method)',source)
        self.assertIn('result.opt("liveAuthorized") == false',source)
    def test_shared_apple_boolean_and_method_guard(self):
        source=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertIn('NativeJsonBoundary.allowsResult(method, reply)',source)
        self.assertIn('flag(value["liveAuthorized"]) == false',source)
if __name__=='__main__':unittest.main()
