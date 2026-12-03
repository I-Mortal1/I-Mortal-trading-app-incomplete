"""I_Mortal synthetic command mapping checks; not authenticated native storage."""
from dataclasses import replace,FrozenInstanceError
from pathlib import Path
import hashlib,json,sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_journal_receiver import JournalPeerBinding,parse_journal_operation
from market_command_mapping import map_command_call,inspect_command_commit

class Tests(unittest.TestCase):
    def setUp(self):
        self.epoch='c'*64
        self.packet=dict(protocol='imortal-market-journal-operation-v1',operation='reserve',account_ref='1'*64,epoch_ref='2'*64,catalog_ref='3'*64,request_id='4'*32,request_digest='5'*64,reservation_id='6'*32,expires_ms=104000,command_id='7'*32,store_epoch=self.epoch)
    def fixture(self,**changes):
        raw=json.dumps({**self.packet,**changes},sort_keys=True,separators=(',',':')).encode()
        op=parse_journal_operation(raw,store_epoch=self.epoch)
        return JournalPeerBinding(op.account_ref,op.epoch_ref,op.catalog_ref,op.store_epoch,'8'*64,op.request_id,op.request_digest,op.operation),op
    def call(self,binding,operation):return map_command_call(binding,operation,store_epoch=self.epoch)
    def test_fixed_signature_types_order_and_original_wire_digest(self):
        binding,op=self.fixture();call=self.call(binding,op)
        self.assertEqual(call.function_signature,'i_mortal_market_commands_v1.consume(bytea,bytea,bytea,bytea,bytea)')
        self.assertEqual(call.parameter_types,('bytea',)*5)
        self.assertEqual(call.parameters,(bytes.fromhex('8'*64),bytes.fromhex(op.command_id),hashlib.sha256(op.wire).digest(),bytes.fromhex(op.account_ref),bytes.fromhex(self.epoch)))
        self.assertEqual(call.operation_digest,hashlib.sha256(op.wire).hexdigest())
    def test_both_outcomes_bind_distinct_full_wire(self):
        values=[]
        for outcome in ('observed','uncertain'):
            binding,op=self.fixture(operation='record-outcome',outcome=outcome)
            values.append(self.call(binding,op).operation_digest)
        self.assertNotEqual(*values)
    def test_every_binding_scope_mismatch_denies(self):
        binding,op=self.fixture()
        for field in ('account_ref','epoch_ref','catalog_ref','store_epoch','request_id','request_digest'):
            with self.subTest(field=field),self.assertRaises(ValueError):self.call(replace(binding,**{field:'0'*len(getattr(binding,field))}),op)
        with self.assertRaises(ValueError):self.call(replace(binding,operation='record-outcome'),op)
    def test_invalid_workload_and_active_values_do_not_run_comparison(self):
        binding,op=self.fixture();touched=[]
        class Active:
            def __eq__(self,other):touched.append(True);raise RuntimeError('must not run')
        for value in ('bad','F'*64,True,Active()):
            with self.assertRaises(ValueError):self.call(replace(binding,workload_ref=value),op)
        with self.assertRaises(ValueError):self.call(replace(binding,account_ref=Active()),op)
        self.assertEqual(touched,[])
    def test_operation_field_and_original_wire_drift_denies(self):
        binding,op=self.fixture()
        for changes in ({'command_id':'9'*32},{'account_ref':'9'*64},{'expires_ms':True},{'wire':b'{}'},{'wire':b' '+op.wire}):
            with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_COMMAND_MAPPING_REQUIRED$'):self.call(binding,replace(op,**changes))
    def test_untrusted_objects_are_rejected_before_properties(self):
        binding,op=self.fixture();touched=[]
        class Active:
            @property
            def account_ref(self):touched.append(True);raise RuntimeError('must not run')
        with self.assertRaises(ValueError):self.call(Active(),op)
        with self.assertRaises(ValueError):self.call(binding,Active())
        self.assertEqual(touched,[])
    def test_wrong_epoch_pin_and_extra_capability_arguments_deny(self):
        binding,op=self.fixture()
        with self.assertRaises(ValueError):map_command_call(binding,op,store_epoch='d'*64)
        for key in ('sql','credentials','executor','connection_string'):
            with self.assertRaises(TypeError):map_command_call(binding,op,store_epoch=self.epoch,**{key:object()})
    def test_call_is_immutable_redacted_and_not_authority(self):
        binding,op=self.fixture();call=self.call(binding,op)
        with self.assertRaises(FrozenInstanceError):call.operation_digest='approved'
        self.assertEqual(repr(call),'<I_Mortal fixed command database call; redacted>')
        self.assertFalse(hasattr(call,'execute'));self.assertFalse(hasattr(call,'authorize'))
        self.assertIsInstance(call.parameters,tuple)
    def ack(self,binding,op,**changes):
        return dict(protocol='imortal-market-command-result-v1',operation_digest=hashlib.sha256(op.wire).hexdigest(),workload_ref=binding.workload_ref,command_id=op.command_id,account_ref=op.account_ref,journal_store_epoch=op.store_epoch,command_store_ref='a'*64,command_store_epoch='b'*64,committed=True,affected=1,**changes)
    def encode(self,value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
    def review(self,raw,binding,op,**changes):
        return inspect_command_commit(raw,binding,op,**dict(store_epoch=self.epoch,expected_command_store_ref='a'*64,expected_command_store_epoch='b'*64,**changes))
    def test_commit_review_is_immutable_and_explicitly_not_authority(self):
        binding,op=self.fixture();result=self.review(self.encode(self.ack(binding,op)),binding,op)
        self.assertEqual(result.kind,'unverified-public-command-commit-review')
        with self.assertRaises(FrozenInstanceError):result.kind='accepted'
        self.assertFalse(hasattr(result,'execute'));self.assertFalse(hasattr(result,'authorize'))
    def test_commit_ack_scope_and_identity_substitution_denies(self):
        binding,op=self.fixture()
        for field in ('protocol','operation_digest','workload_ref','command_id','account_ref','journal_store_epoch','command_store_ref','command_store_epoch'):
            value=self.ack(binding,op);value[field]='0'*len(value[field])
            with self.subTest(field=field),self.assertRaises(ValueError):self.review(self.encode(value),binding,op)
    def test_commit_truthy_flags_and_affected_type_confusion_deny(self):
        binding,op=self.fixture()
        for field,bad in [('committed',1),('committed','true'),('committed',False),('affected',True),('affected',1.0),('affected','1'),('affected',0),('affected',2)]:
            value=self.ack(binding,op);value[field]=bad
            with self.subTest(field=field,bad=bad),self.assertRaises(ValueError):self.review(self.encode(value),binding,op)
    def test_commit_missing_extra_and_nested_fields_deny(self):
        binding,op=self.fixture();value=self.ack(binding,op)
        for key in value:
            bad=value.copy();del bad[key]
            with self.assertRaises(ValueError):self.review(self.encode(bad),binding,op)
        with self.assertRaises(ValueError):self.review(self.encode({**value,'credentials':{'synthetic':'forbidden'}}),binding,op)
    def test_commit_noncanonical_duplicate_invalid_and_oversized_wire_deny(self):
        binding,op=self.fixture();raw=self.encode(self.ack(binding,op))
        for bad in (b' '+raw,b'\xff',b'x'*2049,bytearray(raw),b'{"affected":1,"affected":1}',b'[]'):
            with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_COMMAND_COMMIT_REVIEW_REQUIRED$'):self.review(bad,binding,op)
    def test_commit_expected_pins_cannot_be_zero_or_reply_selected(self):
        binding,op=self.fixture();raw=self.encode(self.ack(binding,op))
        for key in ('expected_command_store_ref','expected_command_store_epoch'):
            for pin in ('0'*64,'not-a-pin','d'*64,True):
                kwargs=dict(store_epoch=self.epoch,expected_command_store_ref='a'*64,expected_command_store_epoch='b'*64);kwargs[key]=pin
                with self.assertRaises(ValueError):inspect_command_commit(raw,binding,op,**kwargs)
    def test_commit_operation_or_binding_drift_denies(self):
        binding,op=self.fixture();raw=self.encode(self.ack(binding,op))
        with self.assertRaises(ValueError):self.review(raw,binding,replace(op,expires_ms=104001))
        with self.assertRaises(ValueError):self.review(raw,replace(binding,workload_ref='9'*64),op)
    def test_commit_ack_cannot_cross_terminal_outcomes(self):
        binding,op=self.fixture(operation='record-outcome',outcome='observed');raw=self.encode(self.ack(binding,op))
        other_binding,other=self.fixture(operation='record-outcome',outcome='uncertain')
        with self.assertRaises(ValueError):self.review(raw,other_binding,other)
        self.assertEqual(self.review(raw,binding,op).operation_digest,hashlib.sha256(op.wire).hexdigest())
if __name__=='__main__':unittest.main(verbosity=2)
