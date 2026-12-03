"""I_Mortal writer metadata source contracts, not native behavior acceptance."""
from pathlib import Path
import unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
    def setUp(self):self.source=(BASE/'broker_writer_pipe.c').read_text()
    def test_immutable_expected_snapshot(self):
        self.assertIn('const struct imortal_broker_writer_pipe expected=*input',self.source)
        self.assertIn('sample(&expected,size)&&sample(&expected,size)',self.source)
    def test_exact_nonblocking_cloexec_pipe(self):
        for term in ('F_GETFL)!=(O_WRONLY|O_NONBLOCK)','F_GETFD)!=FD_CLOEXEC',
                     'filesystem.f_type!=PIPEFS_MAGIC','!S_ISFIFO(metadata.st_mode)'):
            self.assertIn(term,self.source)
    def test_exact_expected_identity(self):
        for term in ('metadata.st_dev!=expected->device','metadata.st_ino!=expected->inode',
                     'metadata.st_uid!=expected->owner','metadata.st_gid!=expected->group',
                     'expected.owner!=geteuid()','expected.group!=getegid()',
                     '!expected.owner||!expected.group'):
            self.assertIn(term,self.source)
    def test_actual_atomic_limit_and_frame_bounds(self):
        for term in ('fpathconf(expected->descriptor,_PC_PIPE_BUF)','limit>0&&size<=(size_t)limit',
                     'size<=I_MORTAL_BROKER_FRAME_HEADER','size>I_MORTAL_BROKER_FRAME_MAX'):
            self.assertIn(term,self.source)
    def test_guard_and_no_io_or_authority(self):
        self.assertGreaterEqual(self.source.count('imortal_runtime_guard_check()'),2)
        self.assertGreaterEqual(self.source.count('imortal_runtime_guard_owner()'),2)
        for term in ('write(','read(','open(','connect(','getenv(','execve','adopt(','sign('):
            self.assertNotIn(term,self.source)
    def test_header_limits_claims(self):
        text=(BASE/'broker_writer_pipe.h').read_text()
        for term in ('never authority','not a lock','prevents concurrent replacement',
                     'all five clients/browser remain unaccepted'):
            self.assertIn(term,text)
if __name__=='__main__':unittest.main()
