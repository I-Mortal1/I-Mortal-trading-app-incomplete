import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('inference_preflight',ROOT/'deployment/inference-tee/preflight.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)

class InferencePreflightTests(unittest.TestCase):
    def setUp(self):self.config=json.loads((ROOT/'deployment/inference-tee/config.example.json').read_text())
    def test_template_lists_missing_production_authorities_without_activating(self):
        result=module.inspect(self.config)
        self.assertIn('attested_native_channel_ref',result['missing_or_unverified'])
        self.assertIn('protected_record_key_release_ref',result['missing_or_unverified'])
        self.assertFalse(result['production_ready']);self.assertFalse(result['cloud_changes_made'])
    def test_filled_operator_json_never_becomes_attestation(self):
        for k in module.REQUIRED:self.config[k]='operator-reference'
        self.config['enabled']=True
        result=module.inspect(self.config)
        self.assertFalse(result['production_ready']);self.assertFalse(result['root_authority_verified'])
        self.assertIn('production_activation_requires_independent_authority',result['missing_or_unverified'])
    def test_plaintext_credentials_and_bittensor_activation_are_rejected(self):
        for field in ['api_key','access_token','refresh_token','private_key','seed','password']:
            config=copy.deepcopy(self.config);config['providers']['surplus'][field]='never-store-a-real-key'
            self.assertEqual(module.inspect(config)['scope'],'invalid-public-configuration')
        self.config['providers']['bittensor']['state']='active'
        self.assertEqual(module.inspect(self.config)['scope'],'invalid-public-configuration')
