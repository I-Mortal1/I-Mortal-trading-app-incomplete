"""I_Mortal portable fixture/namespace policy checks; never launch a process."""
import importlib.util,tempfile,unittest,hashlib,struct
from unittest.mock import patch
from pathlib import Path
spec=importlib.util.spec_from_file_location('receiver_namespace_policy',Path(__file__).with_name('verify_receiver_namespaces.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve()
        self.tests=self.root/'components/tee-wallet-custody/tests';self.tests.mkdir(parents=True)
        self.main=self.root/'components/model-principal-resolver/tests/test_model_principal.py';self.main.parent.mkdir(parents=True);self.main.write_text('import test_a\n')
        (self.tests/'test_a.py').write_text('import inspection_fixture\n')
        (self.tests/'inspection_fixture.py').write_text('import test_a\n')
        data=bytearray(80);data[:7]=b'\x7fELF\x02\x01\x01';struct.pack_into('<HHI',data,16,3,62,1)
        self.binary=self.tests/'I_Mortal-bwrap';self.binary.write_bytes(data);self.binary.chmod(0o444)
        self.digest=hashlib.sha256(data).hexdigest()
        self.addCleanup(lambda:self.binary.chmod(0o644) if self.binary.exists() else None)

    def test_only_transitive_public_fixture_files_selected(self):
        (self.root/'.env').write_text('synthetic-not-a-real-secret')
        (self.tests/'unrelated.py').write_text('raise RuntimeError()')
        selected=m.fixture_sources(self.root)
        self.assertEqual({p.name for p in selected},{'test_model_principal.py','test_a.py','inspection_fixture.py'})

    def test_import_cycles_are_bounded(self):
        self.assertEqual(len(m.fixture_sources(self.root)),3)

    def test_shadowed_fixture_name_is_denied(self):
        self.main.write_text('import test_model_principal\n');(self.tests/'test_model_principal.py').write_text('pass\n')
        with self.assertRaisesRegex(ValueError,'ALIAS'):m.fixture_sources(self.root)

    def test_oversized_fixture_denied(self):
        (self.tests/'test_a.py').write_bytes(b'#'+b'x'*(1024*1024))
        with self.assertRaises(ValueError):m.fixture_sources(self.root)

    def test_fixture_count_limit_is_enforced(self):
        self.main.write_text('import test_0\n')
        for i in range(34):(self.tests/('test_'+str(i)+'.py')).write_text('import test_'+str(i+1)+'\n')
        with self.assertRaises(ValueError):m.fixture_sources(self.root)

    def test_unknown_role_cannot_add_mounts_or_commands(self):
        with self.assertRaises(ValueError):m.command('shell',self.root,self.tests)

    def test_namespace_flags_and_roots_are_explicit(self):
        for role in ('node','python'):
            cmd=m.command(role,self.root,self.tests,self.digest)
            for flag in ('--unshare-all','--unshare-user','--disable-userns','--assert-userns-disabled','--clearenv','--die-with-parent','--remount-ro'):self.assertIn(flag,cmd)
            self.assertNotIn('--ro-bind-try',cmd);self.assertNotIn('--share-net',cmd);self.assertNotIn('--cap-add',cmd)
            self.assertEqual(cmd[-1],'--')
            self.assertEqual(cmd[0],str(self.binary));self.assertNotIn('/usr/bin/bwrap',cmd)

    def test_missing_pin_and_changed_candidate_deny_both_roles(self):
        for role in ('node','python'):
            for digest in (None,'',self.digest.upper(),'0'*64):
                with self.subTest(role=role,digest=digest):
                    with self.assertRaises(ValueError):m.command(role,self.root,self.tests,digest)

    def test_writable_candidate_denies_both_roles(self):
        self.binary.chmod(0o644)
        for role in ('node','python'):
            with self.assertRaises(ValueError):m.command(role,self.root,self.tests,self.digest)

    def test_operator_staging_is_layout_bound_and_never_overwrites(self):
        with self.assertRaises(ValueError):m.stage_sandbox(self.root,self.tests)
        policy=m.sandbox_policy();data=self.binary.read_bytes()
        with tempfile.TemporaryDirectory(prefix='imortal-packaged-namespaces-') as tmp:
            base=Path(tmp).resolve();root=base/'image/roots/python';root.mkdir(parents=True)
            fixture=base/'python-fixture';fixture.mkdir();destination=fixture/'I_Mortal-bwrap'
            wrong=base/'node-fixture';wrong.mkdir()
            with self.assertRaises(ValueError):m.stage_sandbox(root,wrong)
            try:
                with patch.object(m,'sandbox_policy',return_value=policy),patch.object(policy,'_reviewed_bytes',return_value=data),patch.object(policy,'REVIEWED_SANDBOX_SHA256',self.digest):
                    self.assertEqual(m.stage_sandbox(root,fixture),self.digest)
                    self.assertEqual(m.stage_sandbox(root,fixture),self.digest)
                    destination.chmod(0o644)
                    with self.assertRaises(ValueError):m.stage_sandbox(root,fixture)
                    self.assertEqual(destination.read_bytes(),data)
            finally:
                if destination.exists():destination.chmod(0o644)

    def test_relative_namespace_roots_are_denied(self):
        with self.assertRaises(ValueError):m.command('node',Path('relative'),self.tests)

if __name__=='__main__':unittest.main()
