"""Negative checks for the release audit; no credentials or network."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('mail_audit', Path(__file__).with_name('test-mail-release-hardening.py'))
audit = importlib.util.module_from_spec(spec); spec.loader.exec_module(audit)


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.inventory = dict(docstrings_removed=True, hidden_native_visibility=True,
                              unneeded_symbols_removed=True, artifacts={})
    def write(self): (self.root/'inventory.json').write_text(json.dumps(self.inventory))
    def test_missing_hardening_denied(self):
        for key in ('docstrings_removed', 'hidden_native_visibility', 'unneeded_symbols_removed'):
            self.inventory[key] = False; self.write()
            with self.assertRaisesRegex(ValueError, 'hardening absent'): audit.check(self.root)
            self.inventory[key] = True
    def test_source_file_denied(self):
        self.write(); (self.root/'credentials.py').write_text('# fixture only')
        with self.assertRaisesRegex(ValueError, 'Unexpected candidate'): audit.check(self.root)
    def test_modified_binary_denied(self):
        (self.root/'mail.so').write_bytes(b'fixture')
        self.inventory['artifacts'] = {'mail.so': '0'*64}; self.write()
        with self.assertRaisesRegex(ValueError, 'Candidate changed'): audit.check(self.root)
    def test_linked_artifact_denied(self):
        target = self.root/'actual'; target.write_bytes(b'fixture')
        (self.root/'mail.so').symlink_to(target)
        import hashlib
        self.inventory['artifacts'] = {'mail.so': hashlib.sha256(b'fixture').hexdigest(),
                                       'actual': hashlib.sha256(b'fixture').hexdigest()}
        self.write()
        with self.assertRaisesRegex(ValueError, 'Candidate changed'): audit.check(self.root)


if __name__ == '__main__': unittest.main()
