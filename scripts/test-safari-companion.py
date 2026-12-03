import contextlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('safari', Path(__file__).with_name('build-safari-extension.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class CompanionBoundary(unittest.TestCase):
    def fixture(self, directory):
        destination = Path(directory) / 'extension'
        shutil.copytree(module.EXTENSION, destination)
        return destination

    def test_current_permissionless_source_and_shared_icons(self):
        self.assertEqual(len(module.validate_extension()), 9)

    def test_permissions_and_page_injection_are_not_accepted(self):
        for key, value in [('permissions', ['storage']), ('host_permissions', ['<all_urls>']),
                           ('content_scripts', []), ('background', {})]:
            with self.subTest(key=key), tempfile.TemporaryDirectory() as temp:
                folder = self.fixture(temp)
                manifest = json.loads((folder / 'manifest.json').read_text())
                manifest[key] = value
                (folder / 'manifest.json').write_text(json.dumps(manifest))
                with self.assertRaisesRegex(ValueError, 'PERMISSIONLESS'):
                    module.validate_extension(folder)

    def test_duplicate_manifest_fields_are_denied(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = self.fixture(temp)
            path = folder / 'manifest.json'
            path.write_text(path.read_text().replace('"manifest_version": 3,', '"manifest_version": 3, "manifest_version": 3,'))
            with self.assertRaisesRegex(ValueError, 'DUPLICATE'):
                module.validate_extension(folder)

    def test_script_external_resource_and_inline_handler_are_denied(self):
        for extra in ('<script></script>', '<img src="https://invalid.example/logo.png">', '<p onclick="run()">x</p>',
                      '<meta http-equiv="refresh" content="0;url=https://invalid.example">', '<svg></svg>'):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temp:
                folder = self.fixture(temp)
                path = folder / 'popup.html'
                path.write_text(path.read_text() + extra)
                with self.assertRaises(ValueError):
                    module.validate_extension(folder)

    def test_relaxed_network_policy_is_denied(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = self.fixture(temp)
            path = folder / 'manifest.json'
            path.write_text(path.read_text().replace("connect-src 'none'", "connect-src *"))
            with self.assertRaisesRegex(ValueError, 'OFFLINE_EXTENSION_CSP_REQUIRED'):
                module.validate_extension(folder)

    def test_external_css_and_extra_executable_file_are_denied(self):
        for name, extra in [('popup.css', '\n@import "https://invalid.example/style.css";'), ('background.js', 'run()')]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                folder = self.fixture(temp)
                path = folder / name
                path.write_text((path.read_text() if path.exists() else '') + extra)
                with self.assertRaises(ValueError):
                    module.validate_extension(folder)

    def test_icon_trailing_data_is_denied(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = self.fixture(temp)
            path = folder / 'icons/icon-128.png'
            path.write_bytes(path.read_bytes() + b'not-image-data')
            with self.assertRaises(ValueError):
                module.validate_extension(folder)

    def test_wrong_or_ambiguous_platform_scheme_is_denied(self):
        self.assertEqual(module.select_scheme(['I-MortalWallet (macOS)', 'I-MortalWallet (iOS)'], 'macOS'), 'I-MortalWallet (macOS)')
        for names in ([], ['Other (macOS)'], ['I-MortalWallet macOS', 'I-MortalWallet macOS Extra']):
            with self.subTest(names=names), self.assertRaises(ValueError):
                module.select_scheme(names, 'macOS')

    def test_non_mac_build_does_not_run_tools_or_create_output(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(module.platform, 'system', return_value='Linux'), patch.object(module.subprocess, 'run') as run:
            output = Path(temp) / 'candidate'
            with self.assertRaisesRegex(ValueError, 'APPLE_SDK_REQUIRED'):
                module.build(output)
            run.assert_not_called()
            self.assertFalse(output.exists())

    def test_all_apple_icon_slots_point_to_exact_pixel_sizes(self):
        import struct
        catalog = json.loads((module.BRAND / 'Contents.json').read_text())
        for image in catalog['images']:
            raw = (module.BRAND / image['filename']).read_bytes()
            width, height, bits, color = struct.unpack('>IIBB', raw[16:26])
            expected = float(image['size'].split('x')[0]) * int(image['scale'][0])
            self.assertEqual((width, height, bits, color), (expected, expected, 8, 2))
        self.assertIn('mac', {image['idiom'] for image in catalog['images']})
        self.assertIn('ios-marketing', {image['idiom'] for image in catalog['images']})

    def test_sdk_message_echo_template_is_replaced_before_build(self):
        with tempfile.TemporaryDirectory() as temp:
            handler = Path(temp) / 'Shared/SafariWebExtensionHandler.swift'
            handler.parent.mkdir()
            handler.write_text('SDK fixture: log and echo incoming payload')
            result = module.install_native_boundary(Path(temp))
            import hashlib
            self.assertEqual(result, hashlib.sha256(module.NATIVE_HANDLER.read_bytes()).hexdigest())
            self.assertEqual(handler.read_bytes(), module.NATIVE_HANDLER.read_bytes())
            self.assertNotIn('SDK fixture', handler.read_text())

    def test_generated_icons_have_no_unassigned_files_and_keep_original_logo(self):
        with tempfile.TemporaryDirectory() as temp:
            catalog = Path(temp) / 'Shared/Assets.xcassets/AppIcon.appiconset'
            catalog.mkdir(parents=True)
            (catalog / 'template-icon.png').write_bytes(b'template')
            module.install_app_icons(temp)
            data = json.loads((catalog / 'Contents.json').read_text())
            assigned = {image['filename'] for image in data['images']}
            self.assertEqual({p.name for p in catalog.iterdir()}, assigned | {'Contents.json'})
            self.assertEqual(len([i for i in data['images'] if i['idiom'] == 'mac']), 10)
            self.assertEqual([i for i in data['images'] if i['idiom'] != 'mac'],
                             [{'idiom': 'universal', 'platform': 'ios', 'size': '1024x1024',
                               'filename': 'icon-1024.png'}])
            for name in assigned:
                self.assertEqual((catalog / name).read_bytes(), (module.BRAND / name).read_bytes())

    def test_icon_replacement_refuses_unexpected_nested_entries(self):
        with tempfile.TemporaryDirectory() as temp:
            catalog = Path(temp) / 'AppIcon.appiconset'
            catalog.mkdir(); (catalog / 'nested').mkdir()
            with self.assertRaisesRegex(ValueError, 'UNEXPECTED_GENERATED_ICON_ENTRY'):
                module.install_app_icons(temp)
            self.assertTrue((catalog / 'nested').is_dir())

    def test_missing_duplicate_or_linked_native_handler_is_denied(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            with self.assertRaises(ValueError):module.install_native_boundary(folder)
            for child in ('one','two'):
                target = folder / child / 'SafariWebExtensionHandler.swift'
                target.parent.mkdir();target.write_text('SDK fixture')
            with self.assertRaises(ValueError):module.install_native_boundary(folder)


if __name__ == '__main__':
    unittest.main()
