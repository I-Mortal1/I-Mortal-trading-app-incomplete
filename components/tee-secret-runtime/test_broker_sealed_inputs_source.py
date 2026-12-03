"""I_Mortal sealed-input source contracts; no native compilation or acceptance."""
from pathlib import Path
import unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
    def setUp(self):self.source=(BASE/'broker_sealed_inputs.c').read_text()
    def test_fixed_roles_only_and_pipe_checks_before_after(self):
        text=self.source[self.source.index('int imortal_broker_sealed_inputs_check'):]
        self.assertEqual(text.count('imortal_broker_pipe_entry_check(&policy)'),2)
        self.assertIn('sealed_public(3,executable_pin,1)',text)
        self.assertIn('sealed_public(4,bootstrap_pin,0)',text)
        self.assertLess(text.index('memcpy(executable_pin'),text.index('imortal_broker_pipe_entry_check'))
    def test_all_required_seals_and_anonymous_owned_tmpfs(self):
        for term in ('F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE','TMPFS_MAGIC',
                     'before.st_nlink!=0','before.st_uid!=geteuid()','before.st_gid!=getegid()',
                     'flags!=(executable?FD_CLOEXEC:0)'):
            self.assertIn(term,self.source)
    def test_bounded_exact_hash_and_elf_abi(self):
        for term in ('128*1024*1024:128*1024','EVP_sha256()','length==32','CRYPTO_memcmp(actual,expected,32)',
                     'ELFCLASS64','ELFDATA2LSB','EM_X86_64','EV_CURRENT'):
            self.assertIn(term,self.source)
    def test_file_identity_flags_and_seals_rechecked(self):
        for term in ('same_file(&before,&after)','fcntl(fd,F_GETFD)!=flags',
                     'fcntl(fd,F_GET_SEALS)!=actual_seals','a->st_ctim.tv_nsec==b->st_ctim.tv_nsec',
                     'a.st_dev==b.st_dev&&a.st_ino==b.st_ino','same_file(&a,&final_a)','same_file(&b,&final_b)'):
            self.assertIn(term,self.source)
    def test_no_paths_network_execution_or_input_release(self):
        for operation in ('open(','recv(','send(','connect(','execve','getenv(','write(',
                          'close(','dup2(','sign('):
            self.assertNotIn(operation,self.source)
        self.assertNotRegex(self.source,r'\bread\s*\(')
    def test_header_explicitly_requires_independent_admission(self):
        header=(BASE/'broker_sealed_inputs.h').read_text()
        for term in ('independently approved/current','public artifacts','No production wiring',
                     'not five-platform acceptance','Does not own/close FDs'):
            self.assertIn(term,header)
if __name__=='__main__':unittest.main()
