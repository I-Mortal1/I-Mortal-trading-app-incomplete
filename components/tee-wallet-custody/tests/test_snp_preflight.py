"""Configuration inventory cannot authorize hardware or signing."""
import importlib.util, unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('custody_preflight_snp', Path(__file__).resolve().parents[1]/'preflight.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class SnpPreflightTests(unittest.TestCase):
 def test_google_profile_does_not_require_azure_maa_or_claim_acceptance(self):
  result=module.inspect({'enabled':False,'platform':'amd-sev-snp','attestation_provider':'google-native-snp-v1','workload_trust_model':'google-vtpm-plus-snp'})
  self.assertNotIn('maa_issuer',result['missing_or_unapproved']);self.assertIn('signed_bootstrap_enrollment',result['missing_or_unapproved']);self.assertFalse(result['ready_for_live_custody'])
 def test_unknown_profile_and_implicit_trust_remain_blocked(self):
  for provider,missing in [('unknown','explicit_snp_attestation_provider'),('google-native-snp-v1','explicit_google_vtpm_trust_model')]:
   result=module.inspect({'enabled':False,'platform':'amd-sev-snp','attestation_provider':provider})
   self.assertIn(missing,result['missing_or_unapproved']);self.assertFalse(result['protected_validation_performed'])
