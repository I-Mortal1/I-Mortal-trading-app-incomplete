import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('applepack',Path(__file__).with_name('package-apple-native-checks.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)

class PackageChecks(unittest.TestCase):
    def test_encoded_private_source_denied_before_any_archive(self):
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        der=ed25519.Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        for name,data in [('ordinary.swift',b'let ordinary="'+base64.b64encode(der)+b'"'),('ordinary.json',json.dumps({'ordinary':base64.b64encode(b'{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}').decode()}).encode())]:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as folder:
                root=Path(folder);source=root/name;source.write_bytes(data);output=root/'review.zip'
                inventory={name:hashlib.sha256(data).hexdigest()}
                with patch.object(module.ci,'source_inventory',return_value=inventory):
                    with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE') as caught:module.build(output,root=root)
                self.assertNotIn('SENSITIVE_TEST_CANARY',str(caught.exception))
                self.assertFalse(output.exists());self.assertEqual(set(root.iterdir()),{source})
    def test_archive_matches_closed_source_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            archive=Path(directory)/'source.zip';result=module.build(archive)
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),result['sha256'])
            with zipfile.ZipFile(archive) as package:
                manifest=json.loads(package.read('apple-native-source-manifest.json'))
                self.assertIn('components/apple/ReleaseHardening.xcconfig',manifest['source_sha256'])
                self.assertEqual(set(package.namelist()),set(manifest['source_sha256'])|{'apple-native-source-manifest.json','RUN-MAC.txt'})
                for name,digest in manifest['source_sha256'].items():
                    self.assertFalse(Path(name).is_absolute());self.assertNotIn('..',Path(name).parts)
                    self.assertEqual(hashlib.sha256(package.read(name)).hexdigest(),digest)
                self.assertFalse(manifest['production_ready']);self.assertFalse(manifest['uploaded'])
                self.assertIn('.github/workflows/apple-native-checks.yml',manifest['source_sha256'])
                for name in module.ci.DIAGNOSTIC_INPUTS:self.assertIn('components/apple/DeviceTestApp/'+name,manifest['source_sha256'])
                hook='components/apple/DeviceTestApp/ci_scripts/ci_post_clone.sh'
                self.assertEqual((package.getinfo(hook).external_attr>>16)&0o777,0o700)
                self.assertFalse(any(name.endswith(('.p12','.mobileprovision','.xcuserstate')) for name in package.namelist()))
    def test_handoff_requires_manifest_and_independent_archive_hash(self):
        self.assertIn('--expected-manifest apple-native-source-manifest.json',module.INSTRUCTIONS)
        self.assertIn('separately supplied archive SHA256',module.INSTRUCTIONS)
    def test_existing_archive_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'existing.zip';path.write_bytes(b'existing')
            with self.assertRaises(FileExistsError):module.build(path)
            self.assertEqual(path.read_bytes(),b'existing')
    def test_reproducible_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            first=module.build(Path(directory)/'a.zip');second=module.build(Path(directory)/'b.zip')
            self.assertEqual(first['sha256'],second['sha256'])

class AtomicPublication(unittest.TestCase):
    def test_generated_instructions_cannot_bypass_content_guard(self):
        import base64
        encoded=base64.b64encode(b'{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}').decode()
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'final.zip'
            with patch.object(module,'INSTRUCTIONS','notes '+encoded):
                with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE'):module.build(path)
            self.assertFalse(path.exists());self.assertEqual(list(Path(folder).iterdir()),[])
    def test_write_failure_leaves_no_final_or_partial_archive(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'final.zip'
            with patch.object(module.zipfile.ZipFile,'writestr',side_effect=OSError('synthetic write failure')):
                with self.assertRaises(OSError):module.build(path)
            self.assertFalse(path.exists());self.assertEqual(list(Path(folder).iterdir()),[])
    def test_changed_source_inventory_leaves_no_final_archive(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'final.zip';actual=module.ci.source_inventory(module.ROOT);changed=dict(actual);changed[next(iter(changed))]='0'*64
            with patch.object(module.ci,'source_inventory',side_effect=[actual,changed]):
                with self.assertRaises(ValueError):module.build(path)
            self.assertFalse(path.exists());self.assertEqual(list(Path(folder).iterdir()),[])
    def test_failed_publication_cleans_temporary_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'final.zip'
            with patch.object(module.os,'link',side_effect=OSError('synthetic publish failure')):
                with self.assertRaises(OSError):module.build(path)
            self.assertFalse(path.exists());self.assertEqual(list(Path(folder).iterdir()),[])
    def test_racing_destination_is_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'final.zip';original=module.os.link
            def race(source,destination,**kw):
                Path(destination).write_bytes(b'preserve racing file');return original(source,destination,**kw)
            with patch.object(module.os,'link',side_effect=race):
                with self.assertRaises(FileExistsError):module.build(path)
            self.assertEqual(path.read_bytes(),b'preserve racing file');self.assertEqual(list(Path(folder).iterdir()),[path])
    def test_symlink_destination_never_followed(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'target';target.write_bytes(b'preserve target');path=Path(folder)/'final.zip';path.symlink_to(target)
            with self.assertRaises(FileExistsError):module.build(path)
            self.assertEqual(target.read_bytes(),b'preserve target');self.assertTrue(path.is_symlink())
    def test_success_has_single_final_file_and_no_staging_link(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'final.zip';module.build(path)
            self.assertEqual(list(Path(folder).iterdir()),[path]);self.assertEqual(path.stat().st_nlink,1)
            self.assertEqual(path.stat().st_mode&0o777,0o600)

if __name__=='__main__':unittest.main()
