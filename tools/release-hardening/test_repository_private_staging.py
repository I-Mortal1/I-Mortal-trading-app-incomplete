"""I_Mortal inactive staging tests: disposable public files only."""
from dataclasses import FrozenInstanceError, replace
import hashlib, os, shutil, stat, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import I_Mortal_repository_staging as staging
import repository_packages as p
from test_repository_control_tar import tar_member, archive
from test_repository_inventory_manifest import ManifestTests

class StagingTests(unittest.TestCase):
    def setUp(self):
        self.base=Path(tempfile.mkdtemp(prefix='imortal-public-stage-',dir='/tmp'))
        os.chmod(self.base,0o700)
        self.parent=os.open(self.base,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        self.raw=archive(tar_member('usr/lib/public.so',b'Q'))
        inv=p.inspect_public_data_tar(self.raw,allowed_prefixes=('usr/lib',),maximum_tar_bytes=8192,maximum_members=16,maximum_file_bytes=4096,maximum_total_file_bytes=8192)
        merged=p.merge_public_data_inventories((inv,),maximum_total_members=32,maximum_total_file_bytes=8192)
        self.manifest=ManifestTests().raw(merged)
    def tearDown(self):
        os.close(self.parent)
        assert self.base.parent==Path('/tmp') and self.base.name.startswith('imortal-public-stage-')
        for root,dirs,files in os.walk(self.base,followlinks=False):
            os.chmod(root,0o700)
            for name in dirs:
                path=Path(root)/name
                if not path.is_symlink(): os.chmod(path,0o700)
        shutil.rmtree(self.base)
    def run_stage(self,**kw):
        values=dict(parent_fd=self.parent,stage_name='candidate',source_tars=(self.raw,),manifest_raw=self.manifest,allowed_prefixes=('usr/lib',));values.update(kw)
        return staging.stage_public_sources(**values)
    def denied(self,**kw):
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_STAGING_QUARANTINE_REQUIRED$'):self.run_stage(**kw)
    def test_exact_public_tree_readback_and_modes(self):
        result=self.run_stage();self.assertEqual((result.file_count,result.file_bytes),(1,1))
        self.assertEqual((self.base/'candidate/usr/lib/public.so').read_bytes(),b'Q')
        self.assertEqual(stat.S_IMODE((self.base/'candidate/usr/lib/public.so').stat().st_mode),0o400)
        self.assertEqual(stat.S_IMODE((self.base/'candidate').stat().st_mode),0o500)
        with self.assertRaises(FrozenInstanceError):result.file_count=2
    def test_manifest_denied_before_write(self):
        self.denied(manifest_raw=self.manifest+b' ');self.assertFalse((self.base/'candidate').exists())
    def test_existing_stage_untouched(self):
        (self.base/'candidate').mkdir();(self.base/'candidate/keep').write_bytes(b'P');self.denied();self.assertEqual((self.base/'candidate/keep').read_bytes(),b'P')
    def test_symlink_target_untouched(self):
        (self.base/'outside').mkdir();(self.base/'candidate').symlink_to('outside',target_is_directory=True);self.denied();self.assertEqual(list((self.base/'outside').iterdir()),[])
    def test_unsafe_parent_mode(self):
        os.chmod(self.base,0o755);self.denied();self.assertFalse((self.base/'candidate').exists())
    def test_invalid_stage_name(self):
        for name in ('../outside','/tmp/outside','.','a/b',True):self.denied(stage_name=name)
    def test_unqualified_archive_link(self):
        self.denied(source_tars=(archive(tar_member('usr/lib/a',b'',kind=b'2',link='outside')),));self.assertFalse((self.base/'candidate').exists())
    def test_zero_write_quarantines_partial_tree(self):
        with patch.object(staging.os,'write',return_value=0):self.denied()
        self.assertTrue((self.base/'candidate').is_dir())
    def test_sync_failure_quarantines_partial_tree(self):
        with patch.object(staging.os,'fsync',side_effect=OSError('PUBLIC_FAULT')):self.denied()
        self.assertTrue((self.base/'candidate').is_dir())
    def test_readback_substitution_denies(self):
        with patch.object(staging.os,'read',return_value=b'P'):self.denied()
    def test_clock_failure_denies_before_write(self):
        with patch.object(staging.time,'monotonic_ns',side_effect=OSError('PUBLIC_FAULT')):self.denied()
        self.assertFalse((self.base/'candidate').exists())
    def test_parent_descriptor_not_consumed(self):
        before=os.fstat(self.parent);self.run_stage();after=os.fstat(self.parent);self.assertEqual((before.st_dev,before.st_ino),(after.st_dev,after.st_ino))

    def test_partial_writes_complete_exactly(self):
        self.raw=archive(tar_member('usr/lib/public.so',b'QPR'))
        inv=p.inspect_public_data_tar(self.raw,allowed_prefixes=('usr/lib',),maximum_tar_bytes=8192,maximum_members=16,maximum_file_bytes=4096,maximum_total_file_bytes=8192)
        self.manifest=ManifestTests().raw(p.merge_public_data_inventories((inv,),maximum_total_members=32,maximum_total_file_bytes=8192))
        original=os.write
        with patch.object(staging.os,'write',side_effect=lambda fd,data:original(fd,data[:1])):result=self.run_stage()
        self.assertEqual(result.file_bytes,3)
        self.assertEqual((self.base/'candidate/usr/lib/public.so').read_bytes(),b'QPR')
    def test_close_acknowledgment_loss_never_retries_descriptor(self):
        original=os.close;calls=[];first=True
        def close(fd):
            nonlocal first
            calls.append(fd);original(fd)
            if first:first=False;raise OSError('PUBLIC_CLOSE_ACK_LOST')
        with patch.object(staging.os,'close',side_effect=close):self.denied()
        self.assertEqual(len(calls),len(set(calls)))
    def test_clock_reversal_denies_before_write(self):
        with patch.object(staging.time,'monotonic_ns',side_effect=[100,99]):self.denied()
        self.assertFalse((self.base/'candidate').exists())
    def test_negative_clock_denies_before_write(self):
        with patch.object(staging.time,'monotonic_ns',return_value=-1):self.denied()
        self.assertFalse((self.base/'candidate').exists())
    def mutate_during_read(self,change):
        original=os.read;changed=False
        def read(fd,n):
            nonlocal changed
            value=original(fd,n)
            if not changed:changed=True;change()
            return value
        with patch.object(staging.os,'read',side_effect=read):self.denied()
    def test_path_replacement_after_descriptor_read_denies(self):
        def change():
            target=self.base/'candidate/usr/lib/public.so';target.unlink();target.write_bytes(b'P');target.chmod(0o400)
        self.mutate_during_read(change)
    def test_directory_replacement_after_descriptor_read_denies(self):
        def change():
            parent=self.base/'candidate/usr';(parent/'lib').rename(parent/'old');(parent/'lib').mkdir(mode=0o700)
        self.mutate_during_read(change)
    def test_extra_member_after_descriptor_read_denies(self):
        self.mutate_during_read(lambda:(self.base/'candidate/unexpected').write_bytes(b'P'))
    def test_permission_change_failure_quarantines(self):
        with patch.object(staging.os,'fchmod',side_effect=OSError('PUBLIC_CHMOD_FAULT')):self.denied()
        self.assertTrue((self.base/'candidate').is_dir())

    def test_ignored_directory_permission_change_denies(self):
        original=os.fchmod
        def chmod(fd,mode):
            if mode!=0o500:original(fd,mode)
        with patch.object(staging.os,'fchmod',side_effect=chmod):self.denied()
    def test_directory_permission_drift_at_parent_sync_denies(self):
        original=os.fsync
        def sync(fd):
            original(fd)
            if fd==self.parent:(self.base/'candidate').chmod(0o700)
        with patch.object(staging.os,'fsync',side_effect=sync):self.denied()
    def test_extra_entry_at_parent_sync_denies(self):
        original=os.fsync
        def sync(fd):
            original(fd)
            if fd==self.parent:
                root=self.base/'candidate';root.chmod(0o700);(root/'late').write_bytes(b'P');root.chmod(0o500)
        with patch.object(staging.os,'fsync',side_effect=sync):self.denied()
    def test_file_permission_drift_at_parent_sync_denies(self):
        original=os.fsync
        def sync(fd):
            original(fd)
            if fd==self.parent:(self.base/'candidate/usr/lib/public.so').chmod(0o600)
        with patch.object(staging.os,'fsync',side_effect=sync):self.denied()
    def test_directory_budget_quarantines_bounded_partial_tree(self):
        self.raw=archive(*(tar_member('/'.join(['usr','x'+str(n)]+['a']*29),b'',kind=b'5',mode=0o755) for n in range(9)))
        inv=p.inspect_public_data_tar(self.raw,allowed_prefixes=('usr',),maximum_tar_bytes=65536,maximum_members=16,maximum_file_bytes=4096,maximum_total_file_bytes=8192)
        self.manifest=ManifestTests().raw(p.merge_public_data_inventories((inv,),maximum_total_members=32,maximum_total_file_bytes=8192))
        self.denied(allowed_prefixes=('usr',));self.assertTrue((self.base/'candidate').is_dir())
    def test_deadline_after_partial_creation_retains_quarantine(self):
        values=iter(range(0,100_000_000_000,10_000_000_000))
        with patch.object(staging.time,'monotonic_ns',side_effect=lambda:next(values)):self.denied()
        self.assertTrue((self.base/'candidate').is_dir())

    def inspect_stage(self,expected):
        return staging.inspect_retained_public_stage(self.parent,'candidate',(self.raw,),self.manifest,expected,allowed_prefixes=('usr/lib',))
    def test_retained_complete_stage_after_parent_reopen(self):
        expected=self.run_stage();os.close(self.parent);self.parent=os.open(self.base,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        self.assertEqual(self.inspect_stage(expected),expected)
    def test_retained_inspection_never_mutates_filesystem(self):
        expected=self.run_stage()
        from contextlib import ExitStack
        with ExitStack() as stack:
            for name in ('write','fsync','fchmod','mkdir','unlink','rename','replace'):
                stack.enter_context(patch.object(staging.os,name,side_effect=AssertionError('UNEXPECTED_WRITE')))
            self.assertEqual(self.inspect_stage(expected),expected)
    def test_retained_partial_stage_not_repaired(self):
        with patch.object(staging.os,'write',return_value=0):self.denied()
        root=(self.base/'candidate').stat();expected=staging.UntrustedStagedObservation(hashlib.sha256(self.manifest).hexdigest(),root.st_dev,root.st_ino,1,1)
        before=stat.S_IMODE(root.st_mode)
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_STAGING_QUARANTINE_REQUIRED$'):self.inspect_stage(expected)
        self.assertEqual(stat.S_IMODE((self.base/'candidate').stat().st_mode),before)
    def test_retained_changed_file_bytes_denied(self):
        expected=self.run_stage();file=self.base/'candidate/usr/lib/public.so';file.chmod(0o600);file.write_bytes(b'P');file.chmod(0o400)
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_STAGING_QUARANTINE_REQUIRED$'):self.inspect_stage(expected)
    def test_retained_identical_tree_with_replaced_root_denied(self):
        expected=self.run_stage();(self.base/'candidate').rename(self.base/'kept');self.run_stage()
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_STAGING_QUARANTINE_REQUIRED$'):self.inspect_stage(expected)
    def test_retained_file_symlink_denied(self):
        expected=self.run_stage();parent=self.base/'candidate/usr/lib';parent.chmod(0o700);file=parent/'public.so';file.unlink();(self.base/'outside').write_bytes(b'Q');file.symlink_to(self.base/'outside');parent.chmod(0o500)
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_STAGING_QUARANTINE_REQUIRED$'):self.inspect_stage(expected)
    def test_retained_extra_entry_denied(self):
        expected=self.run_stage();root=self.base/'candidate';root.chmod(0o700);(root/'extra').write_bytes(b'P');root.chmod(0o500)
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_STAGING_QUARANTINE_REQUIRED$'):self.inspect_stage(expected)
    def test_retained_wrong_manifest_observation_denied(self):
        expected=self.run_stage()
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_STAGING_QUARANTINE_REQUIRED$'):self.inspect_stage(replace(expected,manifest_sha256='a'*64))
