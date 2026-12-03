import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('preview_checks', HERE/'run-apple-preview-checks.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
spec = importlib.util.spec_from_file_location('distribution', HERE/'check-apple-preview-distribution.py')
distribution = importlib.util.module_from_spec(spec)
spec.loader.exec_module(distribution)


class HandoffBoundary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()/'handoff'
        self.root.mkdir()
        for name in ('tools/run-apple-preview-checks.py', 'tools/check-apple-preview-distribution.py',
                     'project/I-MortalWalletPreview.xcodeproj/project.pbxproj', 'release-boundary.json', 'README.txt'):
            p = self.root/name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('public unexecuted fixture')
        self.pin = self.repin()

    def repin(self):
        self.files = {p.relative_to(self.root).as_posix(): {'size': p.stat().st_size,
                     'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}
                     for p in self.root.rglob('*') if p.is_file() and p.name != 'handoff-manifest.json'}
        value = {'protocol': 'imortal-private-apple-preview-handoff-v1', 'files': self.files,
                 'production_ready': False, 'live_signing_enabled': False}
        return self.write_manifest(value)

    def write_manifest(self, value):
        raw = json.dumps(value).encode()
        (self.root/'handoff-manifest.json').write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_complete_handoff(self):
        self.assertEqual(len(checks.verify(self.root, self.pin)['files']), 5)

    def test_external_pin_required(self):
        for pin in ('', '0'*64, 'a'*63, 'A'*64, '$(id)'):
            with self.assertRaises(ValueError):
                checks.verify(self.root, pin)

    def test_file_tampering(self):
        (self.root/'README.txt').write_text('modified')
        with self.assertRaises(ValueError):
            checks.verify(self.root, self.pin)

    def test_extra_file(self):
        (self.root/'unlisted.env').write_text('synthetic only')
        with self.assertRaises(ValueError):
            checks.verify(self.root, self.pin)

    def test_missing_file(self):
        (self.root/'README.txt').unlink()
        with self.assertRaises(ValueError):
            checks.verify(self.root, self.pin)

    def test_manifest_tampering(self):
        (self.root/'handoff-manifest.json').write_text('{}')
        with self.assertRaises(ValueError):
            checks.verify(self.root, self.pin)

    def test_duplicate_fields(self):
        with self.assertRaises(ValueError):
            checks.document('{"files":{},"files":{}}')

    def test_nonfinite_fields(self):
        with self.assertRaises(ValueError):
            checks.document('{"size":NaN}')

    def test_false_readiness_is_strict(self):
        value = json.loads((self.root/'handoff-manifest.json').read_text())
        for setting in (True, 0, None, 'false'):
            value['production_ready'] = setting
            pin = self.write_manifest(value)
            with self.assertRaises(ValueError):
                checks.verify(self.root, pin)

    def test_build_hooks_and_remote_packages_denied(self):
        project = self.root/'project/I-MortalWalletPreview.xcodeproj/project.pbxproj'
        for text in ('PBXShellScriptBuildPhase', 'shellScript', 'XCRemoteSwiftPackageReference'):
            project.write_text(text)
            pin = self.repin()
            with self.assertRaises(ValueError):
                checks.verify(self.root, pin)

    def test_non_mac_never_invokes_build_tools(self):
        output = self.root.parent/'output'
        with patch.object(checks.platform, 'system', return_value='Linux'), patch.object(checks.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                checks.build(self.root, output, self.pin)
            run.assert_not_called()
        self.assertFalse(output.exists())

    def test_effective_settings_for_each_apple_target(self):
        for platform in ('iOS', 'macOS'):
            target = 'I-MortalWalletPreview ('+platform+')'
            settings = dict(distribution.RELEASE_POLICY, CODE_SIGNING_ALLOWED='NO', CODE_SIGNING_REQUIRED='NO')
            checks.effective_settings([{'target': target, 'buildSettings': settings}], target, distribution.RELEASE_POLICY)
            for key in settings:
                changed = dict(settings, **{key: 'BROKEN'})
                with self.subTest(platform=platform, key=key):
                    with self.assertRaises(ValueError):
                        checks.effective_settings([{'target': target, 'buildSettings': changed}], target, distribution.RELEASE_POLICY)

    def test_signing_identity_must_be_empty_or_absent(self):
        settings = dict(distribution.RELEASE_POLICY, CODE_SIGNING_ALLOWED='NO', CODE_SIGNING_REQUIRED='NO')
        for value in (None, 'Apple Development', '-'): 
            changed = dict(settings, CODE_SIGN_IDENTITY=value)
            with self.assertRaises(ValueError):
                checks.effective_settings([{'target': 'target', 'buildSettings': changed}], 'target', distribution.RELEASE_POLICY)

    def test_wrong_or_duplicate_effective_target(self):
        for value in ([], {}, [{'target': 'different'}], [{'target': 'target'}]*2):
            with self.assertRaises(ValueError):
                checks.effective_settings(value, 'target', distribution.RELEASE_POLICY)

    def test_record_size_must_not_be_boolean(self):
        value = json.loads((self.root/'handoff-manifest.json').read_text())
        value['files']['README.txt']['size'] = True
        pin = self.write_manifest(value)
        with self.assertRaises(ValueError):
            checks.verify(self.root, pin)


if __name__ == '__main__':
    unittest.main()
