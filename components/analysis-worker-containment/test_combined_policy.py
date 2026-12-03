"""I_Mortal portable diagnostic bootstrap checks; no subprocess execution."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('I_Mortal_combined',Path(__file__).with_name('combined_policy.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class CombinedPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='I_Mortal-analysis-');self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name).resolve();self.root=self.base/'image/roots/node';self.root.mkdir(parents=True)
        self.fixture=self.base/'fixture';self.fixture.mkdir()
        for name in ('usr','lib','lib64','etc','opt'):(self.root/name).mkdir()
        profile_spec=importlib.util.spec_from_file_location('profile',Path(__file__).resolve().parents[2]/'tools/release-hardening/node_network_profile.py')
        profile=importlib.util.module_from_spec(profile_spec);profile_spec.loader.exec_module(profile)
        config=self.root/'etc/imortal/openssl.cnf';config.parent.mkdir()
        config.write_bytes(profile.CONFIGS['etc/imortal/openssl.cnf']);config.chmod(0o444)
        self.addCleanup(lambda:config.chmod(0o644) if config.exists() else None)
        self.guard=self.fixture/'I_Mortal-analysis-guard.so';self.guard.write_bytes(b'public-policy-fixture-not-an-executable');self.guard.chmod(0o444)
        self.digest=hashlib.sha256(self.guard.read_bytes()).hexdigest()
        self.binary=self.fixture/'I_Mortal-bwrap'
        public=bytearray(80);public[:7]=b'\x7fELF\x02\x01\x01';struct.pack_into('<HHI',public,16,3,62,1)
        self.binary.write_bytes(public);self.binary.chmod(0o444)
        self.sandbox_digest=hashlib.sha256(public).hexdigest()

    def call(self,digest=None):return m.worker_command(self.root,self.fixture,self.digest if digest is None else digest,
        sandbox_sha256=self.sandbox_digest)

    def test_fixed_public_preload_and_closed_environment(self):
        args=self.call()
        self.assertEqual(args[-4:],['--setenv','LD_PRELOAD','/test/I_Mortal-analysis-guard.so','--'])
        self.assertIn('--clearenv',args);self.assertIn('--unshare-all',args)
        self.assertNotIn('--bind',args);self.assertNotIn('--share-net',args)

    def test_changed_guard_denies(self):
        self.guard.chmod(0o644);self.guard.write_bytes(b'changed');self.guard.chmod(0o444)
        with self.assertRaises(ValueError):self.call()

    def test_guard_descriptor_change_time_drift_denies(self):
        self._metadata_drift_denies('st_ctime_ns')

    def test_guard_descriptor_owner_drift_denies(self):
        self._metadata_drift_denies('st_uid')

    def _metadata_drift_denies(self,field):
        original=m.os.fstat;inode=self.guard.stat().st_ino;calls=0
        def sample(fd):
            nonlocal calls
            info=original(fd)
            if info.st_ino!=inode:return info
            calls+=1
            fields={name:getattr(info,name) for name in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_uid','st_gid','st_ctime_ns')}
            if calls==2:fields[field]+=1
            return SimpleNamespace(**fields)
        with patch.object(m.os,'fstat',side_effect=sample):
            with self.assertRaisesRegex(ValueError,'^GUARD_SNAPSHOT_CHANGED_OR_MISMATCHED$'):self.call()
        self.assertEqual(calls,2)

    def test_guard_open_requests_close_on_exec_when_supported(self):
        original=m.os.open;flags=[]
        def opened(path,mode,*args,**kwargs):
            if Path(path)==self.guard:flags.append(mode)
            return original(path,mode,*args,**kwargs)
        with patch.object(m.os,'open',side_effect=opened):self.call()
        self.assertEqual(len(flags),1)
        if hasattr(m.os,'O_CLOEXEC'):self.assertTrue(flags[0]&m.os.O_CLOEXEC)

    def test_writable_guard_denies(self):
        self.guard.chmod(0o644)
        with self.assertRaises(ValueError):self.call()

    def test_digest_is_required_and_canonical(self):
        for digest in ('',self.digest.upper(),'0'*63,1,None):
            with self.subTest(digest=digest):
                with self.assertRaises(ValueError):m.worker_command(self.root,self.fixture,digest)

    def test_missing_guard_denies(self):
        self.guard.chmod(0o644);self.guard.unlink()
        with self.assertRaises((ValueError,FileNotFoundError)):self.call()

    def test_directory_cannot_replace_guard(self):
        self.guard.chmod(0o644);self.guard.unlink();self.guard.mkdir()
        with self.assertRaises(ValueError):self.call()

    def test_missing_sandbox_pin_denies(self):
        with self.assertRaises(ValueError):m.worker_command(self.root,self.fixture,self.digest)

    def test_wrong_sandbox_pin_denies(self):
        with self.assertRaises(ValueError):m.worker_command(self.root,self.fixture,self.digest,sandbox_sha256='0'*64)

    def test_private_candidate_is_the_only_sandbox_path(self):
        self.assertEqual(self.call()[0],str(self.binary))
        self.assertNotIn('/usr/bin/bwrap',self.call())


if __name__=='__main__':unittest.main()
