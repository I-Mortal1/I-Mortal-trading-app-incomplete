import importlib.util
from pathlib import Path
import runpy
import tempfile
import unittest
import hashlib
import json
import subprocess
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('hardener', Path(__file__).with_name('harden-python.py'))
hardener = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hardener)


class GuardTests(unittest.TestCase):
    def test_cli_denies_before_argument_parsing(self):
        with patch('argparse.ArgumentParser', side_effect=AssertionError('argument parsing denied')):
            with self.assertRaisesRegex(SystemExit, '^I_Mortal_PREBUILD_SECURITY_DENIED$'):
                runpy.run_path(str(Path(hardener.__file__)), run_name='__main__')

    def test_build_denies_before_inspecting_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output, private = root / 'output', root / 'private'
            with patch.object(hardener._custody, 'audit',
                              side_effect=AssertionError('native custody audit denied')) as audit:
                with self.assertRaisesRegex(SystemExit, '^I_Mortal_PREBUILD_SECURITY_DENIED$'):
                    hardener.build(root / 'absent-source', output, private, 'all')
                audit.assert_not_called()
            self.assertFalse(output.exists())
            self.assertFalse(private.exists())

    def test_native_inspection_failure_cannot_publish_inventory_or_wheel(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';host=source/'components/linux-device-host/host.py';host.parent.mkdir(parents=True)
            host.write_text('def run_cli():\n    return 42\n')
            with patch.object(hardener._custody,'audit',side_effect=ValueError('CUSTODY_FIXTURE_DENIAL')):
                with self.assertRaises(ValueError):hardener.build(source,root/'output',root/'private','linux-host')
            self.assertFalse((root/'output/inventory.json').exists())
            self.assertFalse(list((root/'output').glob('*.whl')))

    def test_post_inspection_artifact_change_denies_final_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);artifact=root/'fixture.so';artifact.write_bytes(b'public fixture')
            reports={'fixture.so':dict(no_known_forbidden_symbols=True,artifact_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest())}
            hardener.verify_native_custody_snapshot([artifact],root,reports)
            artifact.write_bytes(b'changed public fixture')
            with self.assertRaises(ValueError):hardener.verify_native_custody_snapshot([artifact],root,reports)
            with self.assertRaises(ValueError):hardener.verify_native_custody_snapshot([artifact],root,{})

    def test_actual_compiled_host_has_no_runtime_search_path_or_source_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';host=source/'components/linux-device-host/host.py';host.parent.mkdir(parents=True)
            host.write_text('def run_cli():\n    return 42\n')
            hardener.build(source,root/'output',root/'private','linux-host')
            inventory=json.loads((root/'output/inventory.json').read_text())
            self.assertIs(inventory['dynamic_library_search_paths'],False)
            artifact=next((root/'output').glob('imortal_host*.so'))
            dynamic=subprocess.run(['readelf','-d',str(artifact)],capture_output=True,text=True,check=True).stdout
            self.assertNotIn('(RPATH)',dynamic);self.assertNotIn('(RUNPATH)',dynamic)
            spec=importlib.util.spec_from_file_location('imortal_host',artifact)
            module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
            self.assertEqual(module.run_cli(),42)
            self.assertFalse(list((root/'output').rglob('*.py')))
            self.assertFalse(inventory['release_approved']);self.assertFalse(inventory['live_signing_enabled'])
            record=inventory['native_custody_checks'][artifact.name]
            self.assertEqual(record['artifact_sha256'],hashlib.sha256(artifact.read_bytes()).hexdigest())
            self.assertEqual(record['symbol_table'],'dynamic-only')
            self.assertFalse(inventory['native_custody_checks_are_hardware_acceptance'])
            wheel=next((root/'output').glob('*.whl'))
            review=inventory['wheel_custody_checks'][wheel.name]
            self.assertEqual(review['wheel_sha256'],hashlib.sha256(wheel.read_bytes()).hexdigest())
            self.assertEqual(review['native_files_verified'],1)
            self.assertTrue(review['record_verified']);self.assertFalse(review['production_ready'])

    def test_private_encoded_source_is_denied_before_compiler_or_output(self):
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        key=ed25519.Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';host=source/'components/linux-device-host/host.py';host.parent.mkdir(parents=True)
            host.write_bytes(b'value="'+base64.b64encode(key)+b'"')
            with patch.object(hardener.subprocess,'run',side_effect=AssertionError('compiler must not run')):
                with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE'):
                    hardener.build(source,root/'output',root/'private','linux-host')
            self.assertFalse((root/'output').exists());self.assertFalse((root/'private').exists())
    def test_changed_source_or_compiler_copy_cannot_match_inventory(self):
        for selected in ('source','copy'):
            with self.subTest(selected=selected),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);source=root/'source.py';copy=root/'copy.py'
                source.write_bytes(b'# original fixture');copy.write_bytes(source.read_bytes())
                snapshot=[(source,copy,hashlib.sha256(source.read_bytes()).hexdigest())]
                hardener.verify_snapshot(snapshot)
                (source if selected=='source' else copy).write_bytes(b'# changed fixture')
                with self.assertRaisesRegex(ValueError,'snapshot changed'):hardener.verify_snapshot(snapshot)

    def test_replaced_snapshot_symlink_is_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source.py';copy=root/'copy.py';other=root/'other.py'
            source.write_bytes(b'# original fixture');copy.write_bytes(source.read_bytes());other.write_bytes(source.read_bytes())
            snapshot=[(source,copy,hashlib.sha256(source.read_bytes()).hexdigest())]
            source.unlink();source.symlink_to(other)
            with self.assertRaisesRegex(ValueError,'snapshot changed'):hardener.verify_snapshot(snapshot)

    def test_unknown_profile_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, 'Unknown'):
                hardener.build(root / 'source', root / 'output', root / 'private', 'unreviewed')
            self.assertFalse((root / 'output').exists())

    def test_host_profile_rejects_linked_source_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'source/components').mkdir(parents=True)
            (root / 'linked-target').mkdir()
            (root / 'linked-target/host.py').write_text('# fixture only')
            (root / 'source/components/linux-device-host').symlink_to(root / 'linked-target', target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'regular source'):
                hardener.build(root / 'source', root / 'output', root / 'private', 'linux-host')
            self.assertFalse((root / 'output').exists())

    def test_source_overlap_rejected_before_output_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, 'overlap'):
                hardener.build(root, root / 'candidate', root / 'private')
            self.assertFalse((root / 'candidate').exists())

    def test_existing_output_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('source', 'output'):
                (root / name).mkdir()
            with self.assertRaisesRegex(ValueError, 'Fresh'):
                hardener.build(root / 'source', root / 'output', root / 'private')
            self.assertFalse((root / 'private').exists())

    def test_linked_work_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'target').mkdir()
            (root / 'linked').symlink_to(root / 'target', target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'non-linked'):
                hardener.build(root / 'source', root / 'output', root / 'linked')

    def test_missing_sources_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'source').mkdir()
            with self.assertRaisesRegex(ValueError, 'source files'):
                hardener.build(root / 'source', root / 'output', root / 'private')
            self.assertFalse((root / 'output').exists())
