"""I_Mortal public descriptor fixture tests, no executable is launched."""
import hashlib,importlib.util,stat,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch,Mock

spec=importlib.util.spec_from_file_location('I_Mortal_sealed_candidate_tests',Path(__file__).with_name('sealed_sandbox_candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.content=b'public-data-only-fixture'*4;self.digest=hashlib.sha256(self.content).hexdigest()
        self.dependency=SimpleNamespace(_reviewed_bytes=Mock(return_value=self.content),REVIEWED_SANDBOX_SHA256=self.digest)
        self.fcntl=SimpleNamespace(F_SEAL_SEAL=1,F_SEAL_WRITE=2,F_SEAL_GROW=4,F_SEAL_SHRINK=8,F_GET_SEALS=20,F_ADD_SEALS=21)
        self.fcntl.fcntl=Mock(side_effect=lambda fd,op,*args:15 if op==20 else 0)
        self.metadata=SimpleNamespace(st_dev=1,st_ino=2,st_mode=stat.S_IFREG|0o500,st_uid=10,st_gid=10,st_nlink=0,st_size=len(self.content),st_mtime_ns=1,st_ctime_ns=1)
        self.mocks={}
        for name,value in {'memfd_create':Mock(return_value=71),'pwrite':Mock(side_effect=lambda fd,data,offset:len(data)),
            'pread':Mock(side_effect=lambda fd,count,offset:self.content[offset:offset+count]),'fchmod':Mock(),'fstat':Mock(return_value=self.metadata),
            'get_inheritable':Mock(return_value=False),'geteuid':Mock(return_value=10),'close':Mock(),
            'MFD_EXEC':16,'MFD_ALLOW_SEALING':2,'MFD_CLOEXEC':1}.items():
            context=patch.object(m.os,name,value,create=True);context.start();self.addCleanup(context.stop);self.mocks[name]=value
        for context in (patch.object(m,'_platform',return_value=self.fcntl),patch.object(m,'_dependency',return_value=self.dependency)):
            context.start();self.addCleanup(context.stop)

    def test_verified_descriptor_is_owned_and_closed(self):
        with m.prepared_candidate() as fd:
            self.assertEqual(fd,71);self.mocks['close'].assert_not_called()
        self.mocks['close'].assert_called_once_with(71)

    def test_context_exception_closes(self):
        with self.assertRaises(RuntimeError):
            with m.prepared_candidate():raise RuntimeError('public-fixture')
        self.mocks['close'].assert_called_once_with(71)

    def test_source_pin_mismatch_does_not_allocate(self):
        self.dependency.REVIEWED_SANDBOX_SHA256='0'*64
        with self.assertRaises(ValueError):
            with m.prepared_candidate():self.fail('admitted')
        self.mocks['memfd_create'].assert_not_called()

    def test_source_size_bound(self):
        self.dependency._reviewed_bytes.return_value=b'x'*(m.LIMIT+1)
        with self.assertRaises(ValueError):
            with m.prepared_candidate():self.fail('admitted')
        self.mocks['memfd_create'].assert_not_called()

    def assert_denied_closed(self):
        with self.assertRaises((ValueError,OSError)):
            with m.prepared_candidate():self.fail('admitted')
        self.mocks['close'].assert_called_once_with(71)

    def test_zero_write_denies_and_closes(self):
        self.mocks['pwrite'].side_effect=None;self.mocks['pwrite'].return_value=0;self.assert_denied_closed()

    def test_seal_failure_denies_and_closes(self):
        self.fcntl.fcntl.side_effect=OSError('public-test');self.assert_denied_closed()

    def test_missing_seals_denies(self):
        self.fcntl.fcntl.side_effect=lambda *args:7;self.assert_denied_closed()

    def test_inheritable_handle_denies(self):
        self.mocks['get_inheritable'].return_value=True;self.assert_denied_closed()

    def test_linked_destination_denies(self):
        self.metadata.st_nlink=1;self.assert_denied_closed()

    def test_wrong_mode_denies(self):
        self.metadata.st_mode=stat.S_IFREG|0o700;self.assert_denied_closed()

    def test_destination_digest_mismatch_denies(self):
        self.mocks['pread'].side_effect=lambda fd,count,offset:b'z'*min(count,len(self.content)-offset)
        self.assert_denied_closed()

    def test_short_read_denies(self):
        self.mocks['pread'].side_effect=lambda *args:b'';self.assert_denied_closed()

    def test_metadata_changes_deny(self):
        second=SimpleNamespace(**vars(self.metadata));second.st_ctime_ns=2
        self.mocks['fstat'].side_effect=[self.metadata,second];self.assert_denied_closed()

    def test_unsupported_host_denies_before_dependency_read(self):
        with patch.object(m,'_platform',side_effect=ValueError('NATIVE_SUPPORT_REQUIRED')):
            with self.assertRaises(ValueError):
                with m.prepared_candidate():self.fail('admitted')
        self.dependency._reviewed_bytes.assert_not_called()

if __name__=='__main__':unittest.main()
