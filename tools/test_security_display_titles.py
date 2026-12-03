import importlib.util,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('display_titles',Path(__file__).with_name('security_display_titles.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
 def test_new_title_spelling_and_exact_existing_client_compatibility(self):
  self.assertTrue(m.title_allowed('I_Mortal Security'))
  self.assertTrue(m.title_allowed('I-MortalWallet'))
  self.assertFalse(m.title_allowed('I-Mortal New Unapproved Product'))
 def test_display_title_does_not_mutate_protocol_or_contract_bytes(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);folder=root/'security-spec';folder.mkdir();path=folder/'tpm-storage-v1.conf'
   raw=b'contract=LEGACY_STORAGE_V1\n';path.write_bytes(raw);index=m.documents(root)
   self.assertEqual(index['contracts'][0]['display_title'],'I_Mortal TPM Storage V1')
   self.assertEqual(index['contracts'][0]['protocol_identifier'],'LEGACY_STORAGE_V1')
   self.assertEqual(path.read_bytes(),raw)
   self.assertNotIn(b'LEGACY_STORAGE_V1',m.rendered(index))
 def test_invalid_historical_drafts_are_not_presented_as_current_contracts(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);folder=root/'security-spec';folder.mkdir()
   (folder/'test.invalid.conf').write_text('contract=LEGACY_TEST_V1\n')
   self.assertEqual(m.documents(root)['contracts'],[])
 def test_outputs_are_deterministic_and_use_current_project_title(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);folder=root/'security-spec';folder.mkdir();(folder/'account-v1.conf').write_text('contract=LEGACY_ACCOUNT_V1\n')
   self.assertEqual(m.outputs(root),m.outputs(root));self.assertTrue(m.outputs(root)['security-spec/README.md'].startswith(b'# I_Mortal'))

if __name__=='__main__':unittest.main()

