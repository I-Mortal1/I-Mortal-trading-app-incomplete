"""Public build-receipt policy fixtures; no private keys or Go service execution."""
import copy,unittest
import build_candidate as builder

class Tests(unittest.TestCase):
 def test_core_path_and_inventory_pin_must_be_explicit_and_bound(self):
  for field,value in (('compiled_core_candidate',None),('compiled_core_candidate','../outside'),
   ('compiled_core_candidate','components/source-core'),('compiled_core_inventory_sha256','0'*64),
   ('source_sha256',{})):
   with self.subTest(field=field,value=value):
    record=self.fixture();record[field]=value
    with self.assertRaises(ValueError):builder.validate_registry_package(record)
 def fixture(self):
  names={name+'.cpython-312-x86_64-linux-gnu.so' for name in ('guarded_hsm','signed_claims','signed_registry','registry_ipc')}
  return dict(production_ready=False,live_signing_enabled=False,two_builds_identical=True,
   compiled_tests_per_run=75,native_custody_checks_are_hardware_acceptance=False,
   compiled_core_candidate='artifacts/fixture-core',compiled_core_inventory_sha256='b'*64,source_sha256={'artifacts/fixture-core/inventory.json':'b'*64},
   artifacts={name:'a'*64 for name in names},native_package_checks={name:dict(
    artifact_sha256='a'*64,no_known_forbidden_symbols=True,violations=[],
    hardware_non_exportability_proven=False,production_ready=False,live_signing_enabled=False) for name in names})
 def test_current_closed_profile_accepts_only_build_evidence(self):
  record=self.fixture();before=copy.deepcopy(record);builder.validate_registry_package(record)
  self.assertEqual(record,before);self.assertFalse(record['production_ready'])
 def test_legacy_or_wrong_compiled_count_denies(self):
  for count in (66,74,76,True,'75',None):
   with self.subTest(count=count):
    record=self.fixture();record['compiled_tests_per_run']=count
    with self.assertRaises(ValueError):builder.validate_registry_package(record)
 def test_missing_or_enabled_top_level_flags_deny(self):
  for field in ('production_ready','live_signing_enabled','two_builds_identical','native_custody_checks_are_hardware_acceptance'):
   for value in (None,not self.fixture()[field]):
    with self.subTest(field=field,value=value):
     record=self.fixture();record[field]=value
     with self.assertRaises(ValueError):builder.validate_registry_package(record)
 def test_missing_extra_or_relabelled_artifact_denies(self):
  for field in ('artifacts','native_package_checks'):
   record=self.fixture();record[field].pop(next(iter(record[field])))
   with self.assertRaises(ValueError):builder.validate_registry_package(record)
   record=self.fixture();record[field]['unexpected.so']='b'*64
   with self.assertRaises(ValueError):builder.validate_registry_package(record)
 def test_native_hash_flags_and_violations_must_match(self):
  for field,value in (('artifact_sha256','b'*64),('no_known_forbidden_symbols',False),
   ('violations',['RAW_PRIVATE_EXPORT_API']),('hardware_non_exportability_proven',True),
   ('production_ready',True),('live_signing_enabled',True)):
   with self.subTest(field=field):
    record=self.fixture();next(iter(record['native_package_checks'].values()))[field]=value
    with self.assertRaises(ValueError):builder.validate_registry_package(record)
 def test_bad_digest_and_absent_native_checks_deny(self):
  record=self.fixture();record['artifacts'][next(iter(record['artifacts']))]='not-a-hash'
  with self.assertRaises(ValueError):builder.validate_registry_package(record)
  record=self.fixture();del record['native_package_checks']
  with self.assertRaises(ValueError):builder.validate_registry_package(record)

if __name__=='__main__':unittest.main()

