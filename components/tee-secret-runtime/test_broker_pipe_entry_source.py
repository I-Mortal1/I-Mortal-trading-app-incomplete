"""I_Mortal source-contract tests only; no native build/runtime acceptance."""
from pathlib import Path
import unittest

BASE=Path(__file__).parent
class Tests(unittest.TestCase):
    def setUp(self):self.source=(BASE/'broker_pipe_entry.c').read_text()
    def test_root_policy_precedes_descriptor_checks(self):
        self.assertLess(self.source.index('imortal_receiver_root_policy_check(&policy)'),
                        self.source.index('imortal_runtime_guard_null_standard_streams()'))
        self.assertIn('policy.role!=IMORTAL_ROOT_PRINCIPAL',self.source)
    def test_fixed_inventory_not_request_selected(self):
        self.assertIn('const int inventory[]={3,4,5,6,7};',self.source)
        self.assertEqual(self.source.count('imortal_runtime_guard_inherited_descriptors(inventory,5)'),2)
        self.assertIn('const int fd=5+(int)role;',self.source)
    def test_nonblocking_direction_and_no_cloexec(self):
        for value in ('O_RDONLY:O_WRONLY)|O_NONBLOCK','out->fdflags!=0','PIPEFS_MAGIC',
                      'S_ISFIFO','st_uid!=geteuid()','st_gid!=getegid()'):
            self.assertIn(value,self.source)
    def test_distinct_pipe_identities_and_complete_resample(self):
        self.assertIn('before[i].metadata.st_dev==before[j].metadata.st_dev',self.source)
        self.assertIn('before[i].metadata.st_ino==before[j].metadata.st_ino',self.source)
        self.assertIn('!sample(i,&after)||!unchanged(&before[i],&after)',self.source)
        for name in ('st_dev','st_ino','st_mode','st_uid','st_gid','st_rdev'):
            self.assertIn('a->metadata.'+name+'==b->metadata.'+name,self.source)
    def test_no_contents_network_environment_or_execution(self):
        for operation in ('read(','pread(','recv(','send(','connect(','execve','system(',
                          'getenv(','setenv(','write(','close(','dup2('):
            self.assertNotIn(operation,self.source)
    def test_header_does_not_claim_authority(self):
        text=(BASE/'broker_pipe_entry.h').read_text()
        for term in ('NO executable/bootstrap seal/hash verification','independently approved',
                     'all five clients/browser need acceptance','Sequential metadata checks'):
            self.assertIn(term,text)
if __name__=='__main__':unittest.main()
