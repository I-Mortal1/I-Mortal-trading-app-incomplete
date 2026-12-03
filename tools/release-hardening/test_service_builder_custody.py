"""Actual compile/strip/inspection; no service execution, credentials or signing."""
import hashlib,importlib.util,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
def load(component):
 spec=importlib.util.spec_from_file_location(component.replace('-','_'),ROOT/'components'/component/'build_candidate.py')
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
recovery=load('protected-account-recovery');sql=load('protected-sql-admission')

class Tests(unittest.TestCase):
 def actual(self,builder,component=None):
  with tempfile.TemporaryDirectory(prefix='custody-builder-test-',dir=ROOT/'artifacts') as d:
   root=Path(d).resolve();output=root/'candidate';private=root/'private'
   report=builder.build(output,private,*(() if component is None else (component,)))
   artifact=output/report['artifact']
   self.assertEqual(report['artifact_sha256'],hashlib.sha256(artifact.read_bytes()).hexdigest())
   self.assertEqual(report['native_custody']['artifact_sha256'],report['artifact_sha256'])
   self.assertTrue(report['native_custody']['no_known_forbidden_symbols'])
   self.assertEqual(report['native_custody']['symbol_table'],'dynamic-only')
   self.assertFalse(report['native_custody_is_hardware_acceptance'])
   self.assertFalse(report['production_ready']);self.assertFalse(report['live_signing_enabled'])
   self.assertTrue((output/'inventory.json').exists());self.assertTrue((output/'INCOMPLETE_DO_NOT_DEPLOY.txt').exists())
 def test_recovery_authorization_actual_build(self):self.actual(recovery,'recovery-authorization')
 def test_shared_custody_hsm_actual_build(self):self.actual(recovery,'shared-recovery-hsm')
 def test_sql_actual_build(self):self.actual(sql)
 def test_inspection_failure_keeps_sql_unapproved_without_inventory(self):
  with tempfile.TemporaryDirectory(prefix='custody-builder-denial-',dir=ROOT/'artifacts') as d:
   root=Path(d).resolve();output=root/'candidate'
   with patch.object(sql._custody,'audit',side_effect=ValueError('INSPECTION_FIXTURE_DENIAL')):
    with self.assertRaises(ValueError):sql.build(output,root/'private')
   self.assertFalse((output/'inventory.json').exists())
   self.assertTrue((output/'INCOMPLETE_DO_NOT_DEPLOY.txt').exists())

if __name__=='__main__':unittest.main()
