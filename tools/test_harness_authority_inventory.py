import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('harness_inventory', Path(__file__).with_name('audit-harness-authority.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in m.ROOTS:
            (self.root/name).mkdir()

    def test_report_has_categories_and_hashes_but_no_source_values(self):
        p = self.root/'components/worker.mjs'
        p.write_text("import fs from 'node:fs'; const value=process.env.SYNTHETIC_PRIVATE_CANARY;")
        report = m.audit(self.root)
        self.assertEqual(report['source_files_scanned'], 1)
        self.assertEqual(len(report['findings']), 2)
        self.assertNotIn('SYNTHETIC_PRIVATE_CANARY', json.dumps(report))
        self.assertFalse(report['all_harness_security_accepted'])

    def test_environment_and_protected_model_files_are_never_opened(self):
        (self.root/'components/.env.mjs').write_text('private fixture')
        folder = self.root/'components/protected security'
        folder.mkdir()
        (folder/'model.py').write_text('private fixture')
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('must not open')):
            report = m.audit(self.root)
        self.assertEqual(report['source_files_scanned'], 0)
        self.assertEqual(len(report['exclusions']), 2)

    def test_oversized_source_is_a_gap_and_never_read(self):
        (self.root/'components/large.mjs').write_bytes(b'x'*(2*1024*1024+1))
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('must not open')):
            report = m.audit(self.root)
        self.assertEqual(len(report['coverage_gaps']), 1)
        self.assertFalse(report['all_transitive_harnesses_identified'])

if __name__ == '__main__':
    unittest.main()
