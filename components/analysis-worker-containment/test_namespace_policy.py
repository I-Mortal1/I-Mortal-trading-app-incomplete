"""I_Mortal portable diagnostic-policy checks; never execute a subprocess."""
import importlib.util
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
import os
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('analysis_policy', Path(__file__).with_name('namespace_policy.py'))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='I_Mortal-analysis-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base/'image/roots/node'; self.root.mkdir(parents=True)
        self.fixture = self.base/'fixture'; self.fixture.mkdir()
        for name in ('usr', 'lib', 'lib64', 'etc', 'opt'): (self.root/name).mkdir()
        profile_spec=importlib.util.spec_from_file_location('profile',Path(__file__).resolve().parents[2]/'tools/release-hardening/node_network_profile.py')
        profile=importlib.util.module_from_spec(profile_spec);profile_spec.loader.exec_module(profile)
        self.config=self.root/'etc/imortal/openssl.cnf';self.config.parent.mkdir()
        self.config.write_bytes(profile.CONFIGS['etc/imortal/openssl.cnf']);self.config.chmod(0o444)
        self.addCleanup(lambda:self.config.chmod(0o644) if self.config.exists() else None)
        self.binary=self.fixture/'I_Mortal-bwrap'
        public=bytearray(80);public[:7]=b'\x7fELF\x02\x01\x01';struct.pack_into('<HHI',public,16,3,62,1)
        self.binary.write_bytes(public);self.binary.chmod(0o444)
        self.digest=hashlib.sha256(public).hexdigest()

    def command(self,root=None,fixture=None,digest=None):
        return m.command(self.root if root is None else root,self.fixture if fixture is None else fixture,
            self.digest if digest is None else digest)

    def test_missing_configuration_denies_before_sandbox_lookup(self):
        self.config.chmod(0o644);self.config.unlink()
        with patch.object(m,'sandbox_candidate') as candidate:
            with self.assertRaises(FileNotFoundError):self.command()
            candidate.assert_not_called()

    def test_changed_or_writable_configuration_denies(self):
        with self.assertRaises(ValueError):
            self.config.chmod(0o644);self.command()
        self.config.write_bytes(b'x'*262);self.config.chmod(0o444)
        with self.assertRaisesRegex(ValueError,'IMAGE_OPENSSL_CONFIGURATION_REQUIRED'):self.command()

    def test_namespace_and_capability_isolation_is_mandatory(self):
        args = self.command()
        for flag in ('--unshare-all', '--unshare-net', '--clearenv', '--disable-userns', '--assert-userns-disabled', '--die-with-parent'):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index('--cap-drop')+1], 'ALL')
        self.assertNotIn('--share-net', args); self.assertNotIn('--cap-add', args)

    def test_only_initial_root_is_writable_during_construction(self):
        args = self.command()
        self.assertEqual([args[i+1] for i, value in enumerate(args) if value == '--tmpfs'], ['/'])
        self.assertEqual([args[i+1] for i, value in enumerate(args) if value == '--remount-ro'], ['/dev', '/proc', '/'])
        self.assertEqual(args[-1], '--')

    def test_mounts_are_exact_image_roles_and_readonly_fixture(self):
        args = self.command()
        pairs = [(args[i+1], args[i+2]) for i, value in enumerate(args) if value == '--ro-bind']
        self.assertEqual(pairs, [(str(self.root/name), '/'+name) for name in ('usr', 'lib', 'lib64', 'etc', 'opt')]+[(str(self.fixture), '/test')])
        self.assertNotIn('--bind', args); self.assertNotIn('--ro-bind-try', args)

    def test_no_ambient_home_credentials_or_environment_values(self):
        args = self.command()
        variables = {args[i+1]: args[i+2] for i, value in enumerate(args) if value == '--setenv'}
        self.assertEqual(set(variables), {'PATH', 'LANG', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'OPENSSL_CONF'})

    def test_missing_role_directory_denies(self):
        (self.root/'opt').rmdir()
        with self.assertRaises((ValueError, FileNotFoundError)): self.command()

    def test_unrelated_fixture_cannot_be_mounted(self):
        other = self.base/'other'; other.mkdir()
        with self.assertRaises(ValueError): self.command(fixture=other)

    def test_host_root_cannot_be_used_as_image(self):
        with self.assertRaises(ValueError): self.command(root=Path(self.root.anchor))

    def test_relative_paths_deny(self):
        with self.assertRaises(ValueError): self.command(root=Path('relative'))

    def test_exact_candidate_replaces_system_path(self):
        args=self.command()
        self.assertEqual(args[0],str(self.binary))
        self.assertNotIn('/usr/bin/bwrap',args)

    def test_missing_or_noncanonical_digest_denies(self):
        for digest in (None,'',True,'0'*63,self.digest.upper()):
            with self.subTest(digest=digest):
                with self.assertRaises(ValueError):m.command(self.root,self.fixture,digest)

    def test_wrong_digest_has_no_system_fallback(self):
        with self.assertRaises(ValueError):self.command(digest='0'*64)

    def test_writable_candidate_denies(self):
        self.binary.chmod(0o644)
        with self.assertRaises(ValueError):self.command()

    def test_non_elf_candidate_denies_even_with_matching_digest(self):
        self.binary.chmod(0o644);self.binary.write_bytes(b'public non-executable fixture'*4);self.binary.chmod(0o444)
        with self.assertRaises(ValueError):self.command(digest=hashlib.sha256(self.binary.read_bytes()).hexdigest())

    def test_missing_or_directory_candidate_denies(self):
        self.binary.chmod(0o644);self.binary.unlink()
        with self.assertRaises(FileNotFoundError):self.command()
        self.binary.mkdir()
        with self.assertRaises(ValueError):self.command()

    def test_wrong_elf_architecture_denies(self):
        data=bytearray(self.binary.read_bytes());struct.pack_into('<H',data,18,183)
        self.binary.chmod(0o644);self.binary.write_bytes(data);self.binary.chmod(0o444)
        with self.assertRaises(ValueError):self.command(digest=hashlib.sha256(data).hexdigest())

    def test_runtime_permissions_do_not_grant_writes_or_processes(self):
        flags = m.node_flags()
        self.assertFalse(any(flag.startswith(('--allow-fs-write', '--allow-child-process', '--allow-addons', '--allow-worker')) for flag in flags))
        for flag in ('--permission', '--no-addons', '--jitless', '--disallow-code-generation-from-strings'):
            self.assertIn(flag, flags)

    def test_tls_reads_do_not_grant_the_configuration_directory(self):
        flags = m.node_flags()
        reads = {flag.removeprefix('--allow-fs-read=') for flag in flags
                 if flag.startswith('--allow-fs-read=')}
        self.assertEqual(reads, {'/opt/imortal-receiver', '/test',
            '/etc/imortal/openssl.cnf', '/etc/imortal/ca-bundle.pem'})
        self.assertNotIn('--allow-fs-read=/etc/imortal', flags)

    def test_staging_copies_only_reviewed_public_bytes_and_is_idempotent(self):
        content=self.binary.read_bytes()
        self.binary.chmod(0o644);self.binary.unlink()
        self.addCleanup(lambda:self.binary.chmod(0o644) if self.binary.exists() else None)
        with patch.object(m,'_reviewed_bytes',return_value=content), patch.object(m,'REVIEWED_SANDBOX_SHA256',self.digest):
            self.assertEqual(m.stage_reviewed_sandbox(self.root,self.fixture),self.digest)
            self.assertEqual(self.binary.read_bytes(),content)
            self.assertEqual(m.stage_reviewed_sandbox(self.root,self.fixture),self.digest)

    def test_staging_and_configuration_descriptors_are_noninheritable(self):
        content=self.binary.read_bytes();self.binary.chmod(0o644);self.binary.unlink()
        self.addCleanup(lambda:self.binary.chmod(0o644) if self.binary.exists() else None)
        original=m.os.open;observed=[]
        def opened(path,flags,*args,**kwargs):
            fd=original(path,flags,*args,**kwargs)
            if Path(path) in (self.binary,self.config):
                observed.append((Path(path),flags,os.get_inheritable(fd)))
            return fd
        with patch.object(m,'_reviewed_bytes',return_value=content), patch.object(m,'REVIEWED_SANDBOX_SHA256',self.digest), patch.object(m.os,'open',side_effect=opened):
            m.stage_reviewed_sandbox(self.root,self.fixture)
            self.command()
        self.assertGreaterEqual(len(observed),4)
        self.assertTrue(any(path==self.config for path,_,_ in observed))
        self.assertTrue(any(path==self.binary and flags&os.O_WRONLY for path,flags,_ in observed))
        for _,flags,inheritable in observed:
            self.assertFalse(inheritable)
            if hasattr(os,'O_CLOEXEC'):self.assertTrue(flags&os.O_CLOEXEC)

    def test_staging_never_replaces_wrong_existing_candidate(self):
        before=self.binary.read_bytes()
        with patch.object(m,'_reviewed_bytes',return_value=before), patch.object(m,'REVIEWED_SANDBOX_SHA256','0'*64):
            with self.assertRaises(ValueError):m.stage_reviewed_sandbox(self.root,self.fixture)
        self.assertEqual(self.binary.read_bytes(),before)

    def test_staging_does_not_accept_writable_existing_candidate(self):
        self.binary.chmod(0o644)
        with patch.object(m,'_reviewed_bytes',return_value=self.binary.read_bytes()), patch.object(m,'REVIEWED_SANDBOX_SHA256',self.digest):
            with self.assertRaises(ValueError):m.stage_reviewed_sandbox(self.root,self.fixture)


if __name__ == '__main__': unittest.main()
