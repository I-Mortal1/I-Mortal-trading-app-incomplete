"""I_Mortal native pipe candidate source checks; no native compile or FD use."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PATH = ROOT / 'components/analysis-worker-containment/pipe_inventory_candidate.h'


class PipeInventoryCandidateTests(unittest.TestCase):
    def source(self): return PATH.read_text(encoding='utf-8')

    def test_only_anonymous_pipefs_fifo_in_each_direction(self):
        source = self.source()
        for marker in ['i<3', 'O_ACCMODE|O_NONBLOCK', 'i==0?O_RDONLY:O_WRONLY',
                       '!S_ISFIFO(before[i].st_mode)', 'filesystem.f_type!=PIPEFS_MAGIC', 'fdflags&FD_CLOEXEC']:
            self.assertIn(marker, source)

    def test_expected_supervisor_identity_and_nonroot_owner_required(self):
        source = self.source()
        for marker in ['!expected', 'getuid()==0', 'getuid()!=geteuid()', 'before[i].st_uid!=getuid()',
                       'expected[i].owner!=before[i].st_uid', 'expected[i].device!=before[i].st_dev',
                       'expected[i].inode!=before[i].st_ino']:
            self.assertIn(marker, source)

    def test_distinct_roles_and_no_extra_descriptors(self):
        source = self.source()
        for marker in ['before[j].st_dev==before[i].st_dev && before[j].st_ino==before[i].st_ino',
                       'number>2', 'seen&(1U<<(unsigned)number)', 'seen!=7U', 'PROC_SUPER_MAGIC',
                       'if(number==enumeration)continue']:
            self.assertIn(marker, source)

    def test_post_enumeration_identity_and_flag_recheck(self):
        source = self.source()
        for marker in ['after.st_dev!=before[i].st_dev', 'after.st_ino!=before[i].st_ino',
                       'after.st_uid!=before[i].st_uid', 'after.st_mode!=before[i].st_mode',
                       'fcntl(i,F_GETFL)!=original_flags[i]', 'fcntl(i,F_GETFD)!=0']:
            self.assertIn(marker, source)
        self.assertLess(source.index('closedir(directory)'), source.index('struct stat after;'))

    def test_no_read_write_network_exec_or_environment_ports(self):
        source = re.sub(r'/\*.*?\*/', '', self.source(), flags=re.S)
        for name in ['read', 'write', 'pread', 'pwrite', 'readlink', 'socket', 'connect', 'recvmsg',
                     'sendmsg', 'execve', 'system', 'popen', 'getenv', 'setenv', 'fopen']:
            self.assertIsNone(re.search(r'\b'+name+r'\s*\(', source))
        self.assertEqual(re.findall(r'opendir\(([^)]*)\)', source), ['"/proc/self/fd"'])

    def test_existing_entry_not_rewired_or_relaxed(self):
        old = (ROOT / 'components/analysis-worker-containment/entry_input_policy.h').read_text(encoding='utf-8')
        self.assertIn('minor(streams[0].st_rdev)!=3', old)
        self.assertIn('/test/probe.mjs', old)
        for name in ['direct_node_entry.c', 'sealed_entry_bridge.c', 'entry_input_policy.h']:
            self.assertNotIn('pipe_inventory_candidate.h',
                             (ROOT / 'components/analysis-worker-containment' / name).read_text(encoding='utf-8'))


if __name__ == '__main__': unittest.main(verbosity=2)
