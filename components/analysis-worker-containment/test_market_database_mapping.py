"""I_Mortal pure operation mapping fixtures; no SQL execution or credentials."""
from dataclasses import replace,FrozenInstanceError
from pathlib import Path
import hashlib,json,sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_journal_receiver import parse_journal_operation
from market_database_mapping import map_database_call

def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
class Tests(unittest.TestCase):
 def setUp(self):
  self.epoch='c'*64
  self.packet=dict(protocol='imortal-market-journal-operation-v1',operation='reserve',account_ref='1'*64,epoch_ref='2'*64,catalog_ref='3'*64,request_id='4'*32,request_digest='5'*64,reservation_id='6'*32,expires_ms=104000,command_id='7'*32,store_epoch=self.epoch)
 def operation(self,**changes):return parse_journal_operation(encode({**self.packet,**changes}),store_epoch=self.epoch)
 def test_reserve_exact_signature_parameter_types_and_order(self):
  operation=self.operation();call=map_database_call(operation,store_epoch=self.epoch)
  self.assertEqual(call.function_signature,'i_mortal_market_requests_v1.reserve(bytea,bytea,bytea,bytea,bytea,bytea,bigint)')
  self.assertEqual(call.parameter_types,('bytea',)*6+('bigint',))
  self.assertEqual(call.parameters,tuple(bytes.fromhex(self.packet[k]) for k in ['account_ref','request_id','request_digest','epoch_ref','catalog_ref','reservation_id'])+(104000,))
  self.assertEqual(call.operation_digest,hashlib.sha256(operation.wire).hexdigest())
 def test_outcome_exact_expiry_and_terminal_parameter(self):
  for outcome in ['observed','uncertain']:
   call=map_database_call(self.operation(operation='record-outcome',outcome=outcome),store_epoch=self.epoch)
   self.assertEqual(call.function_signature,'i_mortal_market_requests_v1.record_outcome(bytea,bytea,bytea,bytea,bytea,bytea,bigint,text)')
   self.assertEqual(call.parameters[-2:],(104000,outcome));self.assertEqual(call.parameter_types[-2:],('bigint','text'))
 def test_forged_dataclass_scope_cannot_drift_from_original_wire(self):
  operation=self.operation()
  for field,value in [('account_ref','0'*64),('epoch_ref','0'*64),('catalog_ref','0'*64),('request_id','0'*32),('request_digest','0'*64),('reservation_id','0'*32),('expires_ms',104001),('expires_ms',True),('operation','record-outcome'),('outcome','observed')]:
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_DATABASE_MAPPING_REQUIRED$'):map_database_call(replace(operation,**{field:value}),store_epoch=self.epoch)
 def test_wrong_store_epoch_pin_denies(self):
  with self.assertRaises(ValueError):map_database_call(self.operation(),store_epoch='d'*64)
 def test_invalid_wire_or_unknown_operation_denies(self):
  operation=self.operation()
  for wire in [b'{}',b'\xff',b'x'*2049,encode({**self.packet,'operation':'execute-sql'}),encode({**self.packet,'sql':'synthetic forbidden'})]:
   with self.assertRaises(ValueError):map_database_call(replace(operation,wire=wire),store_epoch=self.epoch)
 def test_call_parameters_are_immutable(self):
  call=map_database_call(self.operation(),store_epoch=self.epoch)
  with self.assertRaises(FrozenInstanceError):call.function_signature='other'
  self.assertIsInstance(call.parameters,tuple);self.assertIsInstance(call.parameters[0],bytes)
 def test_no_generic_sql_or_credential_argument(self):
  for extra in ['sql','credentials','connection_string','executor']:
   with self.assertRaises(TypeError):map_database_call(self.operation(),store_epoch=self.epoch,**{extra:object()})
 def test_arbitrary_objects_cannot_execute_getters(self):
  touched=[]
  class Active:
   @property
   def wire(self):touched.append(True);raise RuntimeError('must not run')
  with self.assertRaises(ValueError):map_database_call(Active(),store_epoch=self.epoch)
  self.assertEqual(touched,[])
 def test_altered_field_object_cannot_execute_comparison(self):
  touched=[]
  class Active:
   def __eq__(self,other):touched.append(True);raise RuntimeError('must not run')
  operation=replace(self.operation(),account_ref=Active())
  with self.assertRaises(ValueError):map_database_call(operation,store_epoch=self.epoch)
  self.assertEqual(touched,[])
 def test_repr_does_not_export_parameter_contents(self):
  call=map_database_call(self.operation(),store_epoch=self.epoch)
  self.assertEqual(repr(call),'<I_Mortal fixed journal database call; redacted>')
if __name__=='__main__':unittest.main(verbosity=2)
