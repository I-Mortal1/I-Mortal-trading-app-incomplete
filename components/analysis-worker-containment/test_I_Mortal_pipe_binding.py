"""I_Mortal binding software fixtures; no native topology/authority proof."""
import asyncio
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import stat
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import supervisor_pipe_binding as module
from market_dispatch import MarketAdmission


class Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.life = object.__new__(module.SupervisorChildLifecycle)
        self.live = self.stack.enter_context(patch.object(module.SupervisorChildLifecycle, 'current', return_value=True))
        self.retire = self.stack.enter_context(patch.object(module.SupervisorChildLifecycle, 'close'))
        self.stack.enter_context(patch.object(module.os, 'O_NONBLOCK', 2048, create=True))
        self.rows = {fd: SimpleNamespace(st_dev=1, st_ino=fd, st_mode=stat.S_IFIFO | 0o600,
                                       st_uid=1000, st_gid=1000) for fd in (7, 8, 9)}
        self.flags = {fd: (module.os.O_WRONLY if fd == 7 else module.os.O_RDONLY) | module.os.O_NONBLOCK for fd in self.rows}
        def control(fd, command):
            return self.flags[fd] if command == 1 else 1
        self.stack.enter_context(patch.dict(sys.modules, {'fcntl': SimpleNamespace(fcntl=control, F_GETFL=1, F_GETFD=2, FD_CLOEXEC=1)}))
        self.stack.enter_context(patch.object(module.os, 'fstat', side_effect=lambda fd: self.rows[fd]))
        self.targets = {fd: 'pipe:[' + str(fd) + ']' for fd in self.rows}
        self.link = self.stack.enter_context(patch.object(module.os, 'readlink',
            side_effect=lambda path: self.targets[int(path.rsplit('/', 1)[1])]))
        self.stack.enter_context(patch.object(module.os, 'geteuid', return_value=1000, create=True))
        self.clock = SimpleNamespace(wall=900, tick=10.0)
        self.stack.enter_context(patch.object(module, 'time', SimpleNamespace(
            time_ns=lambda: self.clock.wall * 1_000_000, monotonic=lambda: self.clock.tick)))
        self.calls = 0
        async def authorize(peer, admission):
            self.calls += 1
            return True
        self.authorize = authorize
        self.grant = MarketAdmission('account-a', 'catalog-a', '1'*32, '2'*64, 1000, None, 'epoch-a')

    def binding(self):
        value = module.SupervisorPipeBinding(lifecycle=self.life, parent_fds=(7,8,9),
            account_id='account-a', epoch_id='epoch-a', authorize_current=self.authorize)
        self.addCleanup(value.close)
        return value

    async def test_positive_exact_scope(self):
        binding = self.binding()
        self.assertTrue(await binding.current(binding, self.grant))
        self.assertEqual(self.calls, 1)

    async def test_foreign_scope_does_not_evict_owner(self):
        binding = self.binding()
        self.assertFalse(await binding.current(object(), self.grant))
        for grant in (replace(self.grant, account_id='account-b'), replace(self.grant, epoch_id='epoch-b')):
            self.assertFalse(await binding.current(binding, grant))
        self.assertEqual(self.calls, 0)
        self.assertTrue(await binding.current(binding, self.grant))

    async def test_substituted_pipe_denies_before_authority(self):
        binding = self.binding()
        self.rows[8].st_ino = 88
        self.assertFalse(await binding.current(binding, self.grant))
        self.assertEqual(self.calls, 0)

    async def test_blocking_flags_deny_before_authority(self):
        binding = self.binding()
        self.flags[7] &= ~module.os.O_NONBLOCK
        self.assertFalse(await binding.current(binding, self.grant))
        self.assertEqual(self.calls, 0)

    async def test_death_or_substitution_during_authority_denies(self):
        for change in ('death', 'substitution'):
            with self.subTest(change=change):
                self.live.return_value = True
                self.rows[8].st_ino = 8
                async def authorize(*args):
                    if change == 'death': self.live.return_value = False
                    else: self.rows[8].st_ino = 88
                    return True
                self.authorize = authorize
                binding = self.binding()
                self.assertFalse(await binding.current(binding, self.grant))

    async def test_revocation_is_permanent(self):
        async def authorize(*args): return False
        self.authorize = authorize
        binding = self.binding()
        self.assertFalse(await binding.current(binding, self.grant))
        self.assertFalse(await binding.current(binding, self.grant))
        self.retire.assert_called_once()

    async def test_canceled_lookup_retires_binding(self):
        entered = asyncio.Event()
        async def authorize(*args):
            entered.set()
            await asyncio.Event().wait()
        self.authorize = authorize
        binding = self.binding()
        task = asyncio.create_task(binding.current(binding, self.grant))
        await asyncio.wait_for(entered.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.assertFalse(await binding.current(binding, self.grant))

    async def test_duplicate_pipe_roles_rejected(self):
        self.rows[9].st_ino = 8
        with self.assertRaisesRegex(ValueError, '^SUPERVISED_PIPE_BINDING_REQUIRED$'):
            self.binding()

    async def test_named_fifo_is_not_an_anonymous_pipe(self):
        self.targets[8] = '/I_Mortal-public-named-fifo'
        with self.assertRaisesRegex(ValueError, '^SUPERVISED_PIPE_BINDING_REQUIRED$'):
            self.binding()
        self.assertEqual(self.calls, 0)

    async def test_socket_or_wrong_pipe_target_denied(self):
        for target in ('socket:[8]', 'pipe:[88]', 'pipe:[8] (deleted)'):
            with self.subTest(target=target):
                self.targets[8] = target
                with self.assertRaises(ValueError):self.binding()
        self.assertEqual(self.calls, 0)

    async def test_unavailable_proc_metadata_denies(self):
        self.link.side_effect = PermissionError()
        with self.assertRaises(ValueError):self.binding()
        self.assertEqual(self.calls, 0)

    async def test_target_drift_retires_before_authority(self):
        binding = self.binding()
        self.targets[8] = '/I_Mortal-public-named-fifo'
        self.assertFalse(await binding.current(binding, self.grant))
        self.assertEqual(self.calls, 0)
        self.targets[8] = 'pipe:[8]'
        self.assertFalse(await binding.current(binding, self.grant))

    async def test_target_drift_during_authority_retires(self):
        async def authorize(*args):
            self.targets[8] = '/I_Mortal-public-named-fifo'
            return True
        self.authorize = authorize
        binding = self.binding()
        self.assertFalse(await binding.current(binding, self.grant))

    async def test_earlier_pipe_identity_drift_during_later_role_denies(self):
        def target(path):
            fd = int(path.rsplit('/', 1)[1])
            if fd == 9:
                self.rows[7].st_ino = 77
                self.targets[7] = 'pipe:[77]'
            return self.targets[fd]
        self.link.side_effect = target
        with self.assertRaises(ValueError):self.binding()
        self.assertEqual(self.calls, 0)

    async def test_earlier_pipe_flags_drift_during_later_role_denies(self):
        def target(path):
            fd = int(path.rsplit('/', 1)[1])
            if fd == 9:self.flags[7] &= ~module.os.O_NONBLOCK
            return self.targets[fd]
        self.link.side_effect = target
        with self.assertRaises(ValueError):self.binding()
        self.assertEqual(self.calls, 0)


if __name__ == '__main__': unittest.main(verbosity=2)
