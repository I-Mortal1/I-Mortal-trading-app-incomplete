"""I_Mortal cgroup transfer doubles; no kernel control or child operations."""
from contextlib import ExitStack
import fcntl
import importlib.util
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    'I_Mortal_public_verifier_transfer', Path(__file__).with_name('I_Mortal_linux_verifier_transfer.py'))
transfer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transfer)


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.fds = (10, 11, 15, 16, 12, 13, 14)
        self.info = {fd: SimpleNamespace(st_dev=1, st_ino=fd, st_uid=0,
                    st_mode=(stat.S_IFDIR | 0o700) if fd == 10 else
                    stat.S_IFIFO if fd in (12, 13, 14) else stat.S_IFREG)
                    for fd in self.fds}
        self.fs_kind = 0x63677270
        def statfs(fd, pointer):
            pointer._obj.kind = self.fs_kind
            return 0
        library = SimpleNamespace(fstatfs=Mock(side_effect=statfs))
        self.library = self.stack.enter_context(patch.object(transfer.ctypes, 'CDLL', return_value=library))
        self.stack.enter_context(patch.object(transfer.os, 'fstat', side_effect=lambda fd: self.info[fd]))
        self.flags = self.stack.enter_context(patch.object(transfer.fcntl, 'fcntl', side_effect=
            lambda fd, command: fcntl.FD_CLOEXEC if command == fcntl.F_GETFD
            else os.O_WRONLY if fd == 16 else os.O_RDONLY))
        self.stack.enter_context(patch.object(transfer.os, 'readlink',
            return_value='/sys/fs/cgroup/I_Mortal-operator-diagnostic-' + 'a' * 32))
        self.named = self.stack.enter_context(patch.object(transfer.os, 'stat', side_effect=
            lambda name, **kwargs: self.info[15 if name == 'cgroup.events' else 16]))
        self.events = self.stack.enter_context(patch.object(transfer.os, 'pread',
                                                          return_value=b'populated 1\nfrozen 1\n'))
        self.stack.enter_context(patch.object(transfer.os, 'waitid', return_value=None))
        names = {'cgroup.type': 100, '/proc/self/fdinfo/11': 101, 'cgroup.procs': 102}
        self.stack.enter_context(patch.object(transfer.os, 'open', side_effect=lambda name, *a, **k: names[name]))
        self.content = {100: b'domain\n', 101: b'Pid:\t123\n', 102: b'123\n'}
        self.stack.enter_context(patch.object(transfer.os, 'read', side_effect=lambda fd, size: self.content[fd]))
        self.stack.enter_context(patch.object(transfer.os, 'close'))
        self.scan = self.stack.enter_context(patch.object(transfer.os, 'scandir'))
        self.scan.return_value.__enter__.return_value = []

    def check(self, fds=None):
        return transfer.validate_verifier_cgroup_transfer(*(self.fds if fds is None else fds))

    def denied(self, fds=None):
        with self.assertRaisesRegex(ValueError, '^I_Mortal_VERIFIER_CGROUP_TRANSFER_DENIED$'):
            self.check(fds)

    def test_exact_seven_descriptors(self):
        self.assertIsNone(self.check())

    def test_duplicate_or_boolean_descriptor(self):
        for fds in ((10, 11, 15, 16, 12, 13, 13), (True, 11, 15, 16, 12, 13, 14)):
            self.denied(fds)
        self.library.assert_not_called()

    def test_pipe_alias_with_different_numbers_denied(self):
        self.info[13].st_ino = 12
        self.denied()
        self.library.assert_not_called()

    def test_third_channel_alias_denied(self):
        self.info[14].st_ino = 12
        self.denied()
        self.library.assert_not_called()

    def test_directory_lookalike_filesystem(self):
        self.fs_kind = 0x01021994
        self.denied()

    def test_root_ownership_and_permissions(self):
        self.info[10].st_uid = 1000
        self.denied()
        self.info[10].st_uid = 0
        self.info[10].st_mode |= 0o020
        self.denied()

    def test_substituted_named_control(self):
        self.named.side_effect = None
        self.named.return_value = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=1, st_ino=999)
        self.denied()

    def test_third_pipe_is_required(self):
        self.info[14].st_mode = stat.S_IFREG
        self.denied()

    def test_unfrozen_or_conflicting_events(self):
        for raw in (b'populated 1\nfrozen 0\n', b'populated 1\nfrozen 1\nfrozen 0\n'):
            self.events.return_value = raw
            self.denied()

    def test_pid_mapping_mismatch(self):
        self.content[102] = b'124\n'
        self.denied()

    def test_subgroup_is_rejected(self):
        self.scan.return_value.__enter__.return_value = [SimpleNamespace(is_dir=Mock(return_value=True))]
        self.denied()

    def test_inheritable_descriptor_denied(self):
        self.flags.side_effect = lambda fd, command: 0 if command == fcntl.F_GETFD else os.O_RDONLY
        self.denied()
        self.library.assert_not_called()


if __name__ == '__main__':
    unittest.main()
