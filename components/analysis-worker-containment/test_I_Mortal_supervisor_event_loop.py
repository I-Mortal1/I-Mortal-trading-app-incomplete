"""I_Mortal public wake-pipe source fixtures; no production runtime acceptance."""
import importlib.util
from pathlib import Path
import unittest
import threading
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location('loop_candidate',Path(__file__).with_name('supervisor_event_loop.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_wrong_hosts_and_versions_deny_without_socket_fallback(self):
        for host in ('win32','darwin','ios','android','emscripten'):
            with self.subTest(host=host),patch.object(m.sys,'platform',host):
                with self.assertRaisesRegex(ValueError,'LINUX_PY312_SUPERVISOR_LOOP_REQUIRED'):m.make_supervisor_event_loop()
    def test_writer_accepts_only_one_public_zero_byte(self):
        end=m._WakeEnd(9,writer=True)
        with patch.object(m.os,'write',return_value=1) as write:
            self.assertEqual(end.send(b'\0'),1)
            for value in (b'private',b'',bytearray(b'\0')):
                with self.assertRaises(ValueError):end.send(value)
            write.assert_called_once_with(9,b'\0')
    def test_reader_is_bounded(self):
        end=m._WakeEnd(8,writer=False)
        with patch.object(m.os,'read',return_value=b'\0') as read:
            self.assertEqual(end.recv(4096),b'\0')
            with self.assertRaises(ValueError):end.recv(65536)
            read.assert_called_once_with(8,4096)
    def test_close_retires_descriptor_once(self):
        end=m._WakeEnd(8,writer=False)
        with patch.object(m.os,'close') as close:
            end.close();end.close();close.assert_called_once_with(8)
    def test_wrong_pipe_roles_deny_before_io(self):
        with patch.object(m.os,'read') as read,patch.object(m.os,'write') as write:
            with self.assertRaises(ValueError):m._WakeEnd(8,writer=True).recv(4096)
            with self.assertRaises(ValueError):m._WakeEnd(9,writer=False).send(b'\0')
            read.assert_not_called();write.assert_not_called()

    def test_retired_end_never_reads_or_writes_reused_descriptor(self):
        with patch.object(m.os,'close'),patch.object(m.os,'read') as read,patch.object(m.os,'write') as write:
            reader=m._WakeEnd(8,writer=False);reader.close()
            writer=m._WakeEnd(9,writer=True);writer.close()
            with self.assertRaises(OSError):reader.recv(4096)
            with self.assertRaises(OSError):writer.send(b'\0')
            read.assert_not_called();write.assert_not_called()

    def test_close_waits_for_inflight_nonblocking_public_write(self):
        entered,release,closing=threading.Event(),threading.Event(),threading.Event()
        end=m._WakeEnd(9,writer=True);errors=[]
        def write(fd,data):
            entered.set()
            if not release.wait(2):raise AssertionError('fixture timeout')
            return 1
        def send():
            try:end.send(b'\0')
            except BaseException as error:errors.append(type(error).__name__)
        def close():
            closing.set()
            try:end.close()
            except BaseException as error:errors.append(type(error).__name__)
        with patch.object(m.os,'write',side_effect=write),patch.object(m.os,'close') as close_fd:
            sender=threading.Thread(target=send);closer=threading.Thread(target=close)
            sender.start()
            try:
                self.assertTrue(entered.wait(2));closer.start()
                self.assertTrue(closing.wait(2));close_fd.assert_not_called()
            finally:
                release.set();sender.join(2)
                if closer.ident is not None:closer.join(2)
            self.assertFalse(sender.is_alive());self.assertFalse(closer.is_alive())
            self.assertEqual(errors,[]);close_fd.assert_called_once_with(9)

    def test_failed_close_still_retires_handle(self):
        end=m._WakeEnd(9,writer=True)
        with patch.object(m.os,'close',side_effect=OSError),patch.object(m.os,'write') as write:
            with self.assertRaises(OSError):end.close()
            end.close()
            with self.assertRaises(OSError):end.send(b'\0')
            write.assert_not_called()

if __name__=='__main__':unittest.main()
