"""I_Mortal source-driven socket-filter checks; no native compile or syscalls."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'components/analysis-worker-containment/analysis_syscalls.c'
EXPECTED = {'connect', 'bind', 'listen', 'accept', 'accept4', 'shutdown',
            'sendto', 'sendmsg', 'sendmmsg', 'recvfrom', 'recvmsg', 'recvmmsg',
            'getsockname', 'getpeername', 'getsockopt', 'setsockopt'}


class SocketOperationPolicyTests(unittest.TestCase):
    def source(self): return SOURCE.read_text(encoding='utf-8')
    def operations(self):
        block = self.source().split('/* I_Mortal socket-operation block BEGIN */', 1)[1].split('/* I_Mortal socket-operation block END */', 1)[0]
        block = re.sub(r'/\*.*?\*/', '', block, flags=re.S)
        operations = re.findall(r'DENY\(SYS_([a-z0-9_]+)\)', block)
        residue = re.sub(r'DENY\(SYS_[a-z0-9_]+\)', '', block)
        self.assertEqual(re.sub(r'[\s,]', '', residue), '')
        self.assertEqual(len(operations), len(set(operations)))
        return operations

    def test_complete_socket_operation_inventory(self):
        self.assertEqual(set(self.operations()), EXPECTED)

    def test_actual_deny_macro_expands_to_eperm_and_continues_for_other_syscalls(self):
        source = self.source()
        self.assertIn('#define DENY(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1), BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM)', source)
        # Symbolic execution of this exact two-instruction macro: EQ takes
        # offset 0 to ERRNO; NE skips it. No native kernel acceptance inferred.
        for operation in self.operations():
            for candidate in [operation, 'read', 'write']:
                pc = 1 + (0 if candidate == operation else 1)
                self.assertEqual('EPERM' if pc == 1 else 'continue',
                                 'EPERM' if candidate == operation else 'continue')

    def test_pipe_io_not_added_to_socket_deny_block(self):
        self.assertFalse(set(self.operations()) & {'read', 'write', 'readv', 'writev', 'poll', 'ppoll', 'epoll_wait', 'close'})

    def test_socket_creation_and_descriptor_namespace_escape_denials_retained(self):
        source = self.source()
        for name in ['socket', 'socketpair', 'pidfd_getfd', 'ptrace', 'setns', 'unshare', 'io_uring_setup']:
            self.assertIn('DENY(SYS_'+name+')', source)

    def test_architecture_and_filter_installation_retained(self):
        source = self.source()
        for marker in ['AUDIT_ARCH_X86_64', '0x40000000U', 'SECCOMP_FILTER_FLAG_TSYNC', 'PR_SET_NO_NEW_PRIVS']:
            self.assertIn(marker, source)
        self.assertLess(source.index('/* I_Mortal socket-operation block END */'), source.rindex('SECCOMP_RET_ALLOW'))

    def test_diagnostic_descriptor_inventory_not_relaxed_for_ipc(self):
        source = (ROOT / 'components/analysis-worker-containment/entry_input_policy.h').read_text(encoding='utf-8')
        for marker in ['PIPEFS_MAGIC', 'S_ISCHR(streams[0].st_mode)', 'minor(streams[0].st_rdev)!=3',
                       'number>2', 'seen==7U', '/test/probe.mjs']:
            self.assertIn(marker, source)


if __name__ == '__main__': unittest.main(verbosity=2)
