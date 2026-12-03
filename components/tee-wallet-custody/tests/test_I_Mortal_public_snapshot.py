"""I_Mortal key-free public metadata snapshot checks; not native acceptance."""
import ast
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied,snapshot_public_json,snapshot_inspection_json,canonical
from imortal_custody.private_records import RecordScope,snapshot_record_scope

class Tests(unittest.TestCase):
    def test_plain_metadata_is_detached_with_values_preserved(self):
        original={'release':'a'*64,'version':1,'flags':[True,False,None,{'issued_at':123}]}
        copy=snapshot_public_json(original)
        self.assertEqual(copy,original);self.assertIsNot(copy,original)
        original['flags'][3]['issued_at']=124
        self.assertEqual(copy['flags'][3]['issued_at'],123)
    def test_copy_reduction_and_iteration_hooks_never_run(self):
        touched=[]
        class Active:
            def __deepcopy__(self,memo):touched.append('deepcopy');return {}
            def __reduce__(self):touched.append('reduce');return dict,()
            def __iter__(self):touched.append('iterate');return iter(())
        for value in (Active(),{'nested':Active()},[Active()]):
            with self.assertRaisesRegex(CustodyDenied,'^BOUNDED_PLAIN_PUBLIC_JSON_REQUIRED$'):snapshot_public_json(value)
        self.assertEqual(touched,[])
    def test_container_and_scalar_subclasses_are_not_traversed(self):
        touched=[]
        class ActiveDict(dict):
            def items(self):touched.append(True);return super().items()
        class ActiveList(list):
            def __iter__(self):touched.append(True);return super().__iter__()
        class ActiveString(str):pass
        class ActiveInt(int):pass
        for value in (ActiveDict(a=1),ActiveList([1]),ActiveString('a'),ActiveInt(1)):
            with self.assertRaises(CustodyDenied):snapshot_public_json(value)
        self.assertEqual(touched,[])
    def test_cycles_and_non_string_keys_deny(self):
        cyclic=[];cyclic.append(cyclic)
        for value in (cyclic,{1:'bad'}, {'nested':{None:'bad'}}):
            with self.assertRaises(CustodyDenied):snapshot_public_json(value)
    def test_depth_nodes_and_encoded_size_are_bounded(self):
        deep={}
        for _ in range(34):deep={'child':deep}
        for value in (deep,[None]*100001,'a'*(8*1024*1024+1),'\u2603'*(2*1024*1024)):
            with self.assertRaises(CustodyDenied):snapshot_public_json(value)
    def test_float_bytes_tuple_and_oversized_integer_deny(self):
        for value in (1.0,float('nan'),float('inf'),b'public',(1,),1<<256):
            with self.assertRaises(CustodyDenied):snapshot_public_json(value)
        self.assertEqual(snapshot_public_json((1<<256)-1),(1<<256)-1)
    def test_shared_alias_is_detached_without_rejecting_valid_tree(self):
        shared={'value':1};copy=snapshot_public_json([shared,shared])
        self.assertEqual(copy,[shared,shared]);self.assertIsNot(copy[0],copy[1])
    def test_ten_thousand_file_manifest_preserves_canonical_bytes(self):
        manifest={'files':{f'lib/module-{n}.py':'a'*64 for n in range(10000)},'version':1,'name':'I_Mortal'}
        detached=snapshot_public_json(manifest)
        self.assertEqual(len(detached['files']),10000)
        self.assertEqual(canonical(detached),canonical(manifest))
    def test_record_scope_references_are_detached_without_changing_associated_data(self):
        scope=RecordScope('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000003',1,'connection')
        copy=snapshot_record_scope(scope)
        self.assertEqual(copy,scope);self.assertIsNot(copy,scope)
        self.assertEqual(copy.associated_data(),scope.associated_data())
    def test_record_scope_rejects_active_fields_before_validation_or_copy(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append('copy');return 'bad'
            def __str__(self):touched.append('str');return 'bad'
            def __eq__(self,other):touched.append('eq');return False
        scope=RecordScope(Poison(),'record','key',1,'connection')
        with self.assertRaises(CustodyDenied):snapshot_record_scope(scope)
        with self.assertRaises(CustodyDenied):snapshot_record_scope(Poison())
        self.assertEqual(touched,[])
    def test_inspection_decimals_preserve_bytes_without_relaxing_metadata(self):
        value={'price':1234.5,'samples':[0.0,-0.0,1e-12]}
        copy=snapshot_inspection_json(value)
        self.assertEqual(canonical(copy),canonical(value));self.assertIsNot(copy,value)
        with self.assertRaises(CustodyDenied):snapshot_public_json(value)
    def test_inspection_nonfinite_and_float_subclass_hooks_deny(self):
        touched=[]
        class Poison(float):
            def __repr__(self):touched.append(True);return '1.0'
        for value in (float('nan'),float('inf'),float('-inf'),Poison(1.0)):
            with self.assertRaises(CustodyDenied):snapshot_inspection_json({'price':value})
        self.assertEqual(touched,[])
    def test_target_native_paths_do_not_call_deepcopy(self):
        base=Path(__file__).resolve().parents[1]/'imortal_custody'
        for name in ('native_uniswap_runtime.py','native_uniswap_factory.py','uniswap_enrollment_authority.py','uniswap_enrollment.py','mailbox_factory.py','titan_enrollment.py','uniswap_input_factory.py','uniswap_input_receiver.py','uniswap_input_listener.py','kraken_command.py','inspection_worker.py','transaction_inspection.py','device_wallet_binding.py','account_devices.py'):
            tree=ast.parse((base/name).read_text())
            calls=[n.func.id for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)]
            expected='snapshot_inspection_json' if name in ('inspection_worker.py','transaction_inspection.py') else 'snapshot_public_json'
            self.assertNotIn('deepcopy',calls);self.assertIn(expected,calls)
if __name__=='__main__':unittest.main(verbosity=2)
