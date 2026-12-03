"""I_Mortal software lifecycle fixtures; no process or kernel acceptance."""
from contextlib import ExitStack
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('I_Mortal_child_lifecycle',
    Path(__file__).with_name('supervisor_child_lifecycle.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.poller = Mock()
        self.poller.poll.return_value = []
        self.clock = self.stack.enter_context(patch.object(module.time, 'monotonic', return_value=100.0))
        for name, value in dict(getpid=lambda: 900, getuid=lambda: 1000,
            geteuid=lambda: 1000, pidfd_open=Mock(return_value=7), waitid=Mock(return_value=None),
            close=Mock(), P_PIDFD=3, WEXITED=4, WNOHANG=1, WNOWAIT=16777216).items():
            self.stack.enter_context(patch.object(module.os, name, value, create=True))
        for name, value in dict(poll=Mock(return_value=self.poller), POLLIN=1, POLLERR=8, POLLHUP=16).items():
            self.stack.enter_context(patch.object(module.select, name, value, create=True))
        self.stack.enter_context(patch.object(module.sys, 'platform', 'linux'))
        self.flags = Mock(return_value=1)
        self.users=self.stack.enter_context(patch.object(module.os,'getresuid',return_value=(1000,1000,1000),create=True))
        self.groups=self.stack.enter_context(patch.object(module.os,'getresgid',return_value=(1000,1000,1000),create=True))
        self.supplementary=self.stack.enter_context(patch.object(module.os,'getgroups',return_value=[1000],create=True))
        self.metadata = SimpleNamespace(st_dev=1, st_ino=70, st_mode=0o600, st_uid=1000, st_gid=1000)
        self.stat = self.stack.enter_context(patch.object(module.os, 'fstat', return_value=self.metadata))
        self.stack.enter_context(patch.dict('sys.modules', {
            'fcntl': SimpleNamespace(fcntl=self.flags, F_GETFD=1, FD_CLOEXEC=1)}))

    def lease(self):
        lease = module.SupervisorChildLifecycle(901, 1)
        self.addCleanup(lease.close)
        return lease

    def test_current_child_and_idempotent_retirement(self):
        lease = self.lease()
        self.assertTrue(lease.current())
        lease.close(); lease.close()
        self.assertFalse(lease.current())
        module.os.close.assert_called_once_with(7)

    def test_exit_event_retires_without_another_wait(self):
        lease = self.lease()
        before = module.os.waitid.call_count
        self.poller.poll.return_value = [(7, 1)]
        self.assertFalse(lease.current())
        self.assertEqual(module.os.waitid.call_count, before)
        self.poller.poll.return_value = []
        self.assertFalse(lease.current())

    def test_non_child_and_completed_child_deny(self):
        for result in (ChildProcessError(), SimpleNamespace(si_pid=901)):
            with self.subTest(result=type(result).__name__):
                module.os.waitid.side_effect = result if isinstance(result, Exception) else None
                module.os.waitid.return_value = result
                with self.assertRaisesRegex(ValueError, '^SUPERVISED_CHILD_LIFECYCLE_REQUIRED$'):
                    module.SupervisorChildLifecycle(901, 1)

    def test_expiry_rollback_and_forked_owner_retire(self):
        for mode in ('expiry', 'rollback', 'owner'):
            with self.subTest(mode=mode):
                self.clock.return_value = 100
                with patch.object(module.os, 'getpid', return_value=900) as owner:
                    lease = self.lease()
                    if mode == 'expiry': self.clock.return_value = 101
                    elif mode == 'rollback': self.clock.return_value = 99
                    else: owner.return_value = 902
                    self.assertFalse(lease.current())

    def test_deadline_crossing_during_kernel_check_retires(self):
        lease = self.lease()
        self.clock.side_effect = [100, 101]
        self.assertFalse(lease.current())

    def test_replaced_handle_or_changed_inheritance_permanently_retires(self):
        for change in ('inode', 'flags'):
            with self.subTest(change=change):
                self.metadata.st_ino=70;self.flags.return_value=1
                lease=self.lease()
                before=module.os.waitid.call_count
                if change=='inode':self.metadata.st_ino=71
                else:self.flags.return_value=0
                self.assertFalse(lease.current())
                self.assertEqual(module.os.waitid.call_count,before)
                self.metadata.st_ino=70;self.flags.return_value=1
                self.assertFalse(lease.current())

    def test_handle_substitution_during_kernel_check_retires(self):
        lease=self.lease()
        def replace(*args):self.metadata.st_ino=71
        module.os.waitid.side_effect=replace
        self.assertFalse(lease.current())
        self.metadata.st_ino=70
        self.assertFalse(lease.current())

    def test_saved_privilege_or_root_group_denies_before_pidfd_open(self):
        for port,value in ((self.users,(1000,1000,0)),(self.groups,(1000,1000,0)),(self.supplementary,[0,1000])):
            with self.subTest(value=value):
                old=port.return_value;port.return_value=value
                with self.assertRaises(ValueError):module.SupervisorChildLifecycle(901,1)
                port.return_value=old
        module.os.pidfd_open.assert_not_called()

    def test_identity_drift_before_or_during_wait_permanently_retires(self):
        for during in (False,True):
            with self.subTest(during=during):
                self.users.return_value=(1000,1000,1000);module.os.waitid.side_effect=None
                lease=self.lease()
                def drift(*args):self.users.return_value=(1001,1001,1001)
                if during:module.os.waitid.side_effect=drift
                else:drift()
                self.assertFalse(lease.current())
                self.users.return_value=(1000,1000,1000)
                self.assertFalse(lease.current())

    def test_supplementary_group_change_retires(self):
        lease=self.lease();self.supplementary.return_value=[1000,1001]
        self.assertFalse(lease.current())
        self.supplementary.return_value=[1000]
        self.assertFalse(lease.current())

    def test_inheritable_handle_and_open_failure_deny(self):
        self.flags.return_value = 0
        with self.assertRaises(ValueError): module.SupervisorChildLifecycle(901, 1)
        self.flags.return_value = 1
        module.os.pidfd_open.side_effect = OSError()
        with self.assertRaises(ValueError): module.SupervisorChildLifecycle(901, 1)

    def test_invalid_arguments_never_open_handle(self):
        for pid, ttl in ((True, 1), (0, 1), (900, 1), (901, True), (901, 0), (901, 61), (901, float('nan'))):
            with self.assertRaises(ValueError): module.SupervisorChildLifecycle(pid, ttl)
        module.os.pidfd_open.assert_not_called()

    def test_unsupported_client_hosts_have_no_fallback(self):
        for platform in ('win32', 'darwin', 'ios', 'android', 'emscripten'):
            with patch.object(module.sys, 'platform', platform):
                with self.assertRaises(ValueError): module.SupervisorChildLifecycle(901, 1)
        module.os.pidfd_open.assert_not_called()

    def test_foreign_thread_probe_invalidates_without_kernel_or_close(self):
        lease=self.lease()
        before=module.os.waitid.call_count
        with patch.object(module.threading,'current_thread',return_value=object()):
            self.assertFalse(lease.current())
            module.os.close.assert_not_called()
        self.assertEqual(module.os.waitid.call_count,before)
        self.assertFalse(lease.current())
        module.os.close.assert_called_once_with(7)

    def test_foreign_thread_close_defers_descriptor_to_owner(self):
        lease=self.lease()
        with patch.object(module.threading,'current_thread',return_value=object()):
            lease.close()
            module.os.close.assert_not_called()
        self.assertFalse(lease.current())
        module.os.close.assert_called_once_with(7)
        lease.close()
        module.os.close.assert_called_once_with(7)

    def test_reentrant_probe_during_wait_invalidates_outer_result(self):
        lease=self.lease()
        before=module.os.waitid.call_count
        nested=[]
        def reenter(*args):
            nested.append(lease.current())
            module.os.close.assert_not_called()
        module.os.waitid.side_effect=reenter
        self.assertFalse(lease.current())
        self.assertEqual(nested,[False])
        self.assertEqual(module.os.waitid.call_count,before+1)
        module.os.close.assert_called_once_with(7)

    def test_retirement_during_wait_cannot_return_current(self):
        lease=self.lease()
        def invalidate(*args):
            with patch.object(module.threading,'current_thread',return_value=object()):
                lease.close()
        module.os.waitid.side_effect=invalidate
        self.assertFalse(lease.current())
        self.assertFalse(lease.current())
        module.os.close.assert_called_once_with(7)

    def test_same_thread_close_during_wait_defers_descriptor(self):
        lease=self.lease()
        def retire(*args):
            lease.close()
            module.os.close.assert_not_called()
            self.assertEqual(lease._fd,7)
        module.os.waitid.side_effect=retire
        self.assertFalse(lease.current())
        self.assertFalse(lease._checking)
        self.assertEqual(lease._fd,-1)
        module.os.close.assert_called_once_with(7)

    def test_interrupt_during_wait_closes_then_propagates(self):
        for failure in (KeyboardInterrupt,SystemExit):
            with self.subTest(failure=failure.__name__):
                module.os.waitid.side_effect=None
                module.os.close.reset_mock()
                lease=self.lease()
                module.os.waitid.side_effect=failure()
                with self.assertRaises(failure):lease.current()
                self.assertTrue(lease._retired)
                self.assertFalse(lease._checking)
                self.assertEqual(lease._fd,-1)
                module.os.close.assert_called_once_with(7)

    def test_constructor_interrupt_after_open_closes_then_propagates(self):
        self.stat.side_effect=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            module.SupervisorChildLifecycle(901,1)
        module.os.close.assert_called_once_with(7)


if __name__ == '__main__': unittest.main(verbosity=2)
