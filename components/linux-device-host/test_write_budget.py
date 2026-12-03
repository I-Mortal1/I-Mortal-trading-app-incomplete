"""I_Mortal mock-only native I/O checks; no GUI, child process, keys or builds."""
from pathlib import Path
import importlib.util,types,unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('I_Mortal_write_host',Path(__file__).with_name('host.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
class Pipe:
    def __init__(self,fd):self.fd=fd;self.blocking_calls=0
    def fileno(self):return self.fd
    def write(self,_):self.blocking_calls+=1;raise AssertionError('buffered blocking write forbidden')
    def flush(self):self.blocking_calls+=1;raise AssertionError('buffered flush forbidden')
class Budget(unittest.TestCase):
    def setup_worker(self):
        worker=host.Worker({'workerExecutable':str(Path(__file__).resolve().parent/'I_Mortal-unused-worker')})
        active=types.SimpleNamespace(stdin=Pipe(7),stdout=Pipe(8));worker.process=active
        worker.close=lambda:setattr(worker,'stopped',True)
        return worker,active
    def test_request_hold_precedes_write(self):
        worker,active=self.setup_worker()
        with patch.object(worker,'_write_request') as write:
            with self.assertRaisesRegex(ValueError,'NATIVE_HOST_INTEGRATION_REQUIRED'):
                worker.request({'id':'fixture'},'https://wallet.example')
            write.assert_not_called()

    def test_transport_uses_nonblocking_write_without_buffered_flush(self):
        worker,active=self.setup_worker()
        with patch.object(host.os,'set_blocking',create=True) as mode,patch.object(host.os,'write',side_effect=lambda fd,data:len(data)) as write,patch.object(host.select,'select',side_effect=lambda read,write,error,timeout:(read,write,[])),patch.object(host.time,'monotonic',return_value=0):
            worker._write_request(active,b'public fixture',110)
        mode.assert_called_once_with(7,False);self.assertEqual(active.stdin.blocking_calls,0);self.assertEqual(write.call_count,1)
    def test_expiry_during_write_readiness_prevents_write(self):
        worker,active=self.setup_worker();now=[0]
        def ready(read,write,error,timeout):now[0]=111;return (read,write,[])
        with patch.object(host.os,'set_blocking',create=True),patch.object(host.os,'write') as write,patch.object(host.select,'select',side_effect=ready),patch.object(host.time,'monotonic',side_effect=lambda:now[0]):
            with self.assertRaises(TimeoutError):worker._write_request(active,b'public fixture',110)
        write.assert_not_called();self.assertEqual(active.stdin.blocking_calls,0)
    def test_partial_writes_and_eagain_keep_one_deadline(self):
        worker,active=self.setup_worker();wire=b'public wire';sent=[];steps=[BlockingIOError(),2,100]
        def write(fd,data):
            step=steps.pop(0)
            if isinstance(step,Exception):raise step
            n=min(step,len(data));sent.append(bytes(data[:n]));return n
        with patch.object(host.os,'set_blocking',create=True),patch.object(host.os,'write',side_effect=write),patch.object(host.select,'select',side_effect=lambda read,write,error,timeout:(read,write,[])),patch.object(host.time,'monotonic',return_value=10):
            worker._write_request(active,wire,20)
        self.assertEqual(b''.join(sent),wire);self.assertEqual(steps,[])
    def test_zero_write_is_terminal(self):
        worker,active=self.setup_worker()
        with patch.object(host.os,'set_blocking',create=True),patch.object(host.os,'write',return_value=0),patch.object(host.select,'select',side_effect=lambda read,write,error,timeout:(read,write,[])),patch.object(host.time,'monotonic',return_value=0):
            with self.assertRaises(EOFError):worker._write_request(active,b'public fixture',110)
    def test_other_platforms_install_timeouts_before_backend_dispatch(self):
        root=Path(__file__).resolve().parents[2]
        windows=(root/'components/windows-device-host/NativeWorker.cs').read_text()
        self.assertLess(windows.index('deadline.CancelAfter('),windows.index('await active.StandardInput.WriteLineAsync('))
        apple=(root/'components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift').read_text()
        self.assertLess(apple.index('deadlineTask = Task'),apple.index('try await backend.handle('))
        android=(root/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt').read_text()
        self.assertLess(android.index('view.postDelayed(timeout'),android.index('dispatchBackend(raw, allowedOrigin, cancellation)'))
if __name__=='__main__':unittest.main()
