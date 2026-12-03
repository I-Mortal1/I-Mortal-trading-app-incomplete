"""I_Mortal public resource/schema compatibility; no providers, keys or signing."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tee-wallet-custody'))
from imortal_custody import google_hsm,kms_resource
import execution_scope_schema as schema
import guarded_hsm,signed_claims,signed_registry

class Tests(unittest.TestCase):
    def sample(self):return 'projects/public-test-project/locations/us-central1/keyRings/public/cryptoKeys/public/cryptoKeyVersions/1'
    def test_resource_aliases_preserved(self):
        for module in (google_hsm,signed_claims,signed_registry):self.assertIs(module.VERSION,kms_resource.VERSION)
    def test_canonical_public_resource_examples(self):
        for value in (self.sample(),self.sample().replace('cryptoKeyVersions/1','cryptoKeyVersions/17'),self.sample().replace('keyRings/public','keyRings/Public_1')):
            self.assertIsNotNone(kms_resource.VERSION.fullmatch(value))
    def test_noncanonical_resource_examples_reject(self):
        base=self.sample()
        for value in ('https://cloudkms.googleapis.com/v1/'+base,'../'+base,base+'\n',base+'?token=public',base+'#public',base.replace('cryptoKeyVersions/1','cryptoKeyVersions/01'),base.replace('cryptoKeyVersions/1','cryptoKeyVersions/-1'),base.replace('projects/public','projects/Public')):
            with self.subTest(length=len(value)):self.assertIsNone(kms_resource.VERSION.fullmatch(value))
    def test_schema_aliases_and_fields_preserved(self):
        for module in (guarded_hsm,signed_claims):
            self.assertIs(module.AUTH_FIELDS,schema.AUTH_FIELDS);self.assertIs(module.MANUAL_ACTIONS,schema.MANUAL_ACTIONS)
        self.assertEqual(schema.MANUAL_ACTIONS,frozenset(('swap','sell','send','buy')))
        self.assertEqual(schema.AUTH_FIELDS,frozenset(('account_ref','role','action','policy_digest','key_fingerprint','key_version','signing_digest','grant_ref','wallet_ref','network_ref','inspection_receipt_digest','request_ref')))

if __name__=='__main__':unittest.main(verbosity=2)
