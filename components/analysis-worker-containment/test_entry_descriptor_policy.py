"""I_Mortal source review of native descriptor checks; not kernel acceptance."""
from pathlib import Path
import unittest
class Tests(unittest.TestCase):
    def setUp(self):
        s=Path(__file__).with_name('entry_input_policy.h').read_text()
        self.body=s[s.index('static int exact_descriptors(void)'):s.index('static int exact_environment(void)')]
    def test_no_descriptor_contents_are_read(self):
        for op in ('read(', 'recv(', 'recvmsg(', 'sendmsg(', 'connect('):self.assertNotIn(op,self.body)
    def test_only_null_input_and_distinct_pipe_outputs_are_admitted(self):
        for expression in ('S_ISCHR(streams[0].st_mode)','major(streams[0].st_rdev)!=1','minor(streams[0].st_rdev)!=3','S_ISFIFO(streams[1].st_mode)','S_ISFIFO(streams[2].st_mode)','PIPEFS_MAGIC','number>2'):self.assertIn(expression,self.body)
    def test_every_descriptor_rechecked_after_enumeration(self):
        b=self.body[self.body.index('if(closedir(directory)!=0)'):]
        self.assertIn('if(!valid || seen!=7U)return 0;',b)
        self.assertIn('for(int i=0;i<3;i++)',b)
        for field in ('st_dev','st_ino','st_mode','st_uid','st_gid','st_rdev'):self.assertIn('after.'+field+'!=streams[i].'+field,b)
        self.assertIn('fcntl(i,F_GETFL)!=original_flags[i]',b)
        self.assertIn('fcntl(i,F_GETFD)!=original_fdflags[i]',b)
    def test_flags_observed_before_inventory(self):
        prefix=self.body[:self.body.index('DIR *directory=')]
        self.assertIn('fdflags<0',prefix)
        self.assertIn('original_flags[i]=flags;original_fdflags[i]=fdflags;',prefix)
    def test_native_entry_checks_descriptors_before_runtime_loading(self):
        s=Path(__file__).with_name('direct_node_entry.c').read_text()
        self.assertLess(s.index('if(!exact_descriptors())return 123;'),s.index('int library_fd=sealed_node_library()'))
if __name__=='__main__':unittest.main()
