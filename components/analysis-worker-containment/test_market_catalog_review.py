"""I_Mortal synthetic PUBLIC catalog fixtures; not live capture or authority."""
from copy import deepcopy
from dataclasses import FrozenInstanceError
import hashlib,json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_catalog_review import inspect_market_catalog

def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def fixture():
 flags=dict(login=False,superuser=False,inherit=False,bypass_rls=False,create_role=False,create_database=False,replication=False)
 signatures=['i_mortal_market_requests_v1.record_outcome(bytea,bytea,bytea,bytea,bytea,bytea,bigint,text)','i_mortal_market_requests_v1.reserve(bytea,bytea,bytea,bytea,bytea,bytea,bigint)']
 return dict(protocol='imortal-market-journal-catalog-v1',database_ref='a'*64,store_epoch='b'*64,schema='i_mortal_market_requests_v1',runtime_role='market_runtime',session_role='market_runtime',owner_role='market_owner',runtime_flags={**flags,'login':True},owner_flags=flags,memberships=[],connection_flags=dict(tls=True,schema_usage=True,schema_create=False,database_owner=False,database_create=False,database_temp=False,public_schema_create=False,public_schema_usage=False,transaction_read_only=False,replication_parameter_set=False,replication_parameter_alter_system=False,can_set_owner=False),functions=[dict(signature=signature,owner='market_owner',definition_sha256='c'*64,search_path=['pg_catalog'],security_definer=True,runtime_execute=True,public_execute=False,runtime_can_alter=False) for signature in signatures],tables=[dict(name=name,owner='market_owner',definition_sha256='d'*64,runtime_privileges=[],public_privileges=[],primary_key=['singleton'] if name=='limits' else ['account_ref','request_id'],unique_keys=[] if name=='limits' else [['reservation_id']],states=[] if name=='limits' else ['reserved','observed','uncertain']) for name in ['limits','requests']])
class Tests(unittest.TestCase):
 def inspect(self,value):
  raw=encode(value);return inspect_market_catalog(raw,expected_sha256=hashlib.sha256(raw).hexdigest())
 def denied(self,value):
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_CATALOG_REVIEW_REQUIRED$'):self.inspect(value)
 def test_valid_fixture_is_explicitly_unverified_and_immutable(self):
  result=self.inspect(fixture());self.assertEqual(result.kind,'unverified-public-market-catalog-review')
  self.assertFalse(hasattr(result,'execute'));self.assertFalse(hasattr(result,'authorize'))
  with self.assertRaises(FrozenInstanceError):result.kind='approved'
 def test_missing_or_extra_top_fields_deny(self):
  for key in fixture():
   value=fixture();del value[key];self.denied(value)
  self.denied({**fixture(),'credentials':'synthetic-forbidden-field'})
 def test_all_runtime_role_flag_deviations_deny(self):
  for key in fixture()['runtime_flags']:
   value=fixture();value['runtime_flags'][key]=not value['runtime_flags'][key];self.denied(value)
 def test_all_owner_role_flag_deviations_deny(self):
  for key in fixture()['owner_flags']:
   value=fixture();value['owner_flags'][key]=True;self.denied(value)
 def test_role_alias_or_membership_cannot_supply_extra_authority(self):
  for field,replacement in [('owner_role','market_runtime'),('session_role','other'),('memberships',['database_admin']),('runtime_role','invalid role')]:
   value=fixture();value[field]=replacement;self.denied(value)
 def test_all_connection_privilege_deviations_deny(self):
  for key in fixture()['connection_flags']:
   value=fixture();value['connection_flags'][key]=not value['connection_flags'][key];self.denied(value)
 def test_function_signature_owner_hash_and_execute_policy_deviations_deny(self):
  for field,replacement in [('signature','public.evil()'),('owner','other'),('definition_sha256','0'*64),('search_path',['public','pg_catalog']),('security_definer',False),('runtime_execute',False),('public_execute',True),('runtime_can_alter',True)]:
   value=fixture();value['functions'][0][field]=replacement;self.denied(value)
  value=fixture();value['functions'].reverse();self.denied(value)
 def test_table_access_and_uniqueness_deviations_deny(self):
  for field,replacement in [('owner','other'),('definition_sha256','0'*64),('runtime_privileges',['SELECT']),('public_privileges',['INSERT']),('primary_key',['account_ref','epoch_ref','request_id']),('unique_keys',[]),('states',['reserved','observed','uncertain','reset'])]:
   value=fixture();value['tables'][1][field]=replacement;self.denied(value)
 def test_definition_change_fails_independently_supplied_old_pin(self):
  value=fixture();pin=hashlib.sha256(encode(value)).hexdigest();value['functions'][0]['definition_sha256']='e'*64
  with self.assertRaises(ValueError):inspect_market_catalog(encode(value),expected_sha256=pin)
 def test_noncanonical_duplicate_utf8_or_oversized_wire_denies(self):
  value=fixture();raw=encode(value);pin=hashlib.sha256(raw).hexdigest()
  for bad in [b' '+raw,b'\xff',b'x'*32769,b'{"protocol":"one","protocol":"two"}']:
   with self.assertRaises(ValueError):inspect_market_catalog(bad,expected_sha256=pin)
 def test_wrong_schema_database_ref_epoch_and_pin_deny(self):
  for field,replacement in [('schema','public'),('database_ref','not-a-ref'),('store_epoch','0'*64),('protocol','other')]:
   value=fixture();value[field]=replacement;self.denied(value)
  with self.assertRaises(ValueError):inspect_market_catalog(encode(fixture()),expected_sha256='0'*64)
 def test_boolean_like_numbers_never_satisfy_privilege_flags(self):
  for group,key in [('connection_flags','tls'),('owner_flags','login'),('runtime_flags','login')]:
   value=fixture();value[group][key]=int(value[group][key]);self.denied(value)
if __name__=='__main__':unittest.main(verbosity=2)
