"""I_Mortal public adapter data checks, not registry/authority acceptance."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tee-wallet-custody'))
import guarded_hsm as g

class Active:
    def __deepcopy__(self,memo): raise AssertionError('object copied')
    def __eq__(self,other): raise AssertionError('object compared')
    def __hash__(self): raise AssertionError('object hashed')
    def __bool__(self): raise AssertionError('object coerced')
class ActiveDict(dict):
    def __iter__(self): raise AssertionError('custom dict iterated')
    def __deepcopy__(self,memo): raise AssertionError('custom dict copied')
class ActiveList(list):
    def __iter__(self): raise AssertionError('custom list iterated')
class ActiveString(str):
    def __eq__(self,other): raise AssertionError('custom string compared')
    def __hash__(self): raise AssertionError('custom string hashed')

class Tests(unittest.TestCase):
    def record(self):
        return dict(account_ref='1'*64,role='gateway',key_fingerprint='2'*64,key_version='public-version-1',algorithm='EC_SIGN_P256_SHA256',policy_digest='4'*64,roles=['gateway'],owner_fingerprints=['3'*64],custody='scoped-tee-hsm',hardware_profile='public-fixture',non_exportable=True,imported=False,revision=1,expires_at=1010)
    def test_primitive_snapshot_is_independent(self):
        value=self.record(); result=g._public_execution_record(value)
        value['roles'].clear();value['owner_fingerprints'].clear()
        self.assertEqual(result['roles'],['gateway']);self.assertEqual(result['owner_fingerprints'],['3'*64])
    def test_active_values_never_invoke_hooks(self):
        for value in (Active(),ActiveDict(self.record())):
            with self.assertRaises(ValueError):g._public_execution_record(value)
        for field in self.record():
            for bad in (Active(),ActiveString('untrusted'),ActiveList([])):
                value=self.record();value[field]=bad
                with self.subTest(field=field,kind=type(bad).__name__),self.assertRaises(ValueError):g._public_execution_record(value)
        for field in ('roles','owner_fingerprints'):
            value=self.record();value[field]=[Active()]
            with self.assertRaises(ValueError):g._public_execution_record(value)
    def test_bounds_and_unknown_fields(self):
        for field,bad in (('key_version','x'*1025),('revision',True),('expires_at',1<<63),('roles',['gateway']*2),('owner_fingerprints',['3'*64]*65)):
            value=self.record();value[field]=bad
            with self.assertRaises(ValueError):g._public_execution_record(value)
        value=self.record();value['extra']=Active()
        with self.assertRaises(ValueError):g._public_execution_record(value)
        class ActiveKey(str):
            __hash__=str.__hash__
            def __eq__(self,other):raise AssertionError('custom key compared')
        value=self.record();del value['role'];value[ActiveKey('role')]='gateway'
        with self.assertRaises(ValueError):g._public_execution_record(value)
    def test_role_keeps_bounded_primitive_flow(self):
        record=self.record()
        class Registry:
            def resolve_execution_key(self,*args):return record
            def accounts_for_key(self,*args):return ['1'*64]
            def is_system_identity(self,*args):return False
            def is_current_execution_key(self,snapshot,now):return snapshot==record and now==1001
        self.assertEqual(g._role(Registry(),lambda:1001,'1'*64,'gateway','2'*64,'public-version-1','EC_SIGN_P256_SHA256','4'*64,frozenset({'public-fixture'})),1001)
    def test_role_rejects_response_before_copy_or_further_ports(self):
        class Registry:
            def resolve_execution_key(self,*args):return Active()
            def __getattr__(self,name):raise AssertionError('later registry port used')
        with self.assertRaises(ValueError):g._role(Registry(),lambda:1001,'1'*64,'gateway','2'*64,'public-version-1','EC_SIGN_P256_SHA256','4'*64,frozenset({'public-fixture'}))
    def test_role_rejects_active_account_list(self):
        record=self.record()
        class Registry:
            def resolve_execution_key(self,*args):return record
            def accounts_for_key(self,*args):return [Active()]
            def __getattr__(self,name):raise AssertionError('later registry port used')
        with self.assertRaises(ValueError):g._role(Registry(),lambda:1001,'1'*64,'gateway','2'*64,'public-version-1','EC_SIGN_P256_SHA256','4'*64,frozenset({'public-fixture'}))

if __name__=='__main__':unittest.main(verbosity=2)
