import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PATH=Path(__file__).with_name('collect-wallet-bootstrap-facts.py')
def load():
    spec=importlib.util.spec_from_file_location('bootstrap_facts',PATH)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

class Tests(unittest.TestCase):
    def setUp(self):
        self.module=load()
        temporary=tempfile.TemporaryDirectory(prefix='bootstrap-facts-test-',dir=self.module.root/'artifacts')
        self.addCleanup(temporary.cleanup);self.path=Path(temporary.name)/'facts.json'
        self.result=dict(scope='guest-reported-read-only-bootstrap-observations',hardware_attestation_verified=False,
                         production_authorized=False,candidate_inventory_access='denied',candidate_directories=None)
    def call(self):
        with patch('sys.argv',['collect-wallet-bootstrap-facts.py','--privileged','--output',str(self.path)]),contextlib.redirect_stdout(io.StringIO()):
            self.module.main()
    def test_import_does_not_query_cloud(self):
        with patch('subprocess.run',side_effect=AssertionError('unexpected cloud operation')):load()
    def test_existing_evidence_rejected_before_query(self):
        self.path.write_text('historical evidence');before=hashlib.sha256(self.path.read_bytes()).hexdigest()
        with patch.object(self.module.inventory,'query') as query:
            with self.assertRaises(SystemExit):self.call()
        query.assert_not_called();self.assertEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(),before)
    def test_fresh_path_records_unknown_directory_and_fixed_privileged_command(self):
        with patch.object(self.module.inventory,'query',return_value=self.result) as query:self.call()
        self.assertIsNone(json.loads(self.path.read_text())['candidate_directories'])
        self.assertTrue(query.call_args.args[0][-1].startswith('--command=sudo -n python3 -c '))
    def test_guest_cannot_self_approve_attestation_or_hide_denied_inventory(self):
        for change in ({'production_authorized':True},{'hardware_attestation_verified':True},{'candidate_directories':[]}):
            with patch.object(self.module.inventory,'query',return_value={**self.result,**change}):
                with self.assertRaises(SystemExit):self.call()
            self.assertFalse(self.path.exists())
