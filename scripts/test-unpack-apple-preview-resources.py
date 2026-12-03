import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('unpack', Path(__file__).with_name('unpack-apple-preview-resources.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class BundleChecks(unittest.TestCase):
    def fixture(self, root, entries=None):
        entries = entries or [('wallet.html', b'<html>offline</html>')]
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as z:
            for name, payload in entries:
                z.writestr(name, payload)
        raw = stream.getvalue()
        bundle = root / 'preview-resources'
        bundle.mkdir()
        (bundle / 'part-000.bin').write_bytes(raw)
        manifest = {'protocol': 'imortal-offline-preview-resources-v1',
                    'archive_sha256': module.digest(raw),
                    'parts': [{'name': 'part-000.bin', 'size': len(raw), 'sha256': module.digest(raw)}],
                    'files': {name: {'size': len(payload), 'sha256': module.digest(payload)} for name, payload in entries}}
        return self.save(bundle, manifest), manifest

    def save(self, bundle, manifest):
        raw = json.dumps(manifest).encode()
        (bundle / 'manifest.json').write_bytes(raw)
        return module.digest(raw)

    def test_valid_replacement_preserves_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); pin, _ = self.fixture(root)
            (root / 'WalletPreview').mkdir(); (root / 'WalletPreview/wallet.html').write_bytes(b'old')
            self.assertEqual(module.unpack(root, pin), 1)
            self.assertEqual((root / '.WalletPreview-before-resource-bundle/wallet.html').read_bytes(), b'old')
            self.assertTrue((root / 'PreviewBundleVerified.xcconfig').is_file())

    def test_manifest_pin_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); self.fixture(root)
            with self.assertRaisesRegex(ValueError, 'MANIFEST_PIN'): module.unpack(root, '0' * 64)

    def test_recorded_network_filename_with_underscore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); pin, _ = self.fixture(root, [('network-catalog-ethereum_classic.jpeg', b'fixture')])
            self.assertEqual(module.unpack(root, pin), 1)

    def test_part_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); pin, _ = self.fixture(root)
            (root / 'preview-resources/part-000.bin').write_bytes(b'bad')
            with self.assertRaisesRegex(ValueError, 'PART_PIN'): module.unpack(root, pin)
            self.assertFalse((root / 'PreviewBundleVerified.xcconfig').exists())

    def test_resource_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); _, manifest = self.fixture(root)
            manifest['files']['wallet.html']['sha256'] = '0' * 64
            pin = self.save(root / 'preview-resources', manifest)
            with self.assertRaisesRegex(ValueError, 'RESOURCE_PIN'): module.unpack(root, pin)

    def test_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); pin, _ = self.fixture(root, [('../wallet.html', b'bad')])
            with self.assertRaisesRegex(ValueError, 'RESOURCE_SCHEMA'): module.unpack(root, pin)

    def test_duplicate_entries_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); pin, _ = self.fixture(root, [('wallet.html', b'x'), ('wallet.html', b'x')])
            with self.assertRaisesRegex(ValueError, 'INVENTORY'): module.unpack(root, pin)

    def test_oversized_metadata_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); _, manifest = self.fixture(root)
            manifest['files']['wallet.html']['size'] = module.MAX_FILE + 1
            pin = self.save(root / 'preview-resources', manifest)
            with self.assertRaisesRegex(ValueError, 'RESOURCE_SCHEMA'): module.unpack(root, pin)

    def test_unexpected_checkout_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); pin, _ = self.fixture(root)
            (root / 'WalletPreview').mkdir(); (root / 'WalletPreview/extra.txt').write_bytes(b'keep')
            with self.assertRaisesRegex(ValueError, 'UNEXPECTED_CHECKOUT'): module.unpack(root, pin)
            self.assertEqual((root / 'WalletPreview/extra.txt').read_bytes(), b'keep')

    def test_existing_configuration_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); pin, _ = self.fixture(root)
            (root / 'PreviewBundleVerified.xcconfig').write_text('unapproved')
            with self.assertRaisesRegex(ValueError, 'FRESH_VERIFIED'): module.unpack(root, pin)

    def test_duplicate_manifest_fields_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); _, manifest = self.fixture(root)
            raw = json.dumps(manifest).encode().replace(b'{', b'{"protocol":"duplicate",', 1)
            (root / 'preview-resources/manifest.json').write_bytes(raw)
            with self.assertRaisesRegex(ValueError, 'DUPLICATE_MANIFEST'): module.unpack(root, module.digest(raw))


if __name__ == '__main__':
    unittest.main()
