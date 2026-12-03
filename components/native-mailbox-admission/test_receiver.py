"""I_Mortal public receiver parsing/cleanup tests, not native admission proof."""
from pathlib import Path
import importlib.util,sys,threading,unittest
from types import SimpleNamespace
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'components/tee-wallet-custody'))
package='imortal_native_mailbox_candidate'
spec=importlib.util.spec_from_file_location(package,Path(__file__).with_name('__init__.py'),submodule_search_locations=[str(Path(__file__).parent)])
p=importlib.util.module_from_spec(spec);sys.modules[package]=p;spec.loader.exec_module(p)
spec=importlib.util.spec_from_file_location(package+'.receiver',Path(__file__).with_name('receiver.py'))
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
from imortal_custody.common import CustodyDenied,canonical

class Foreign(dict):pass
class Poison:
    calls=0
    def __eq__(self,other):Poison.calls+=1;raise AssertionError()
    def __deepcopy__(self,memo):Poison.calls+=1;raise AssertionError()
    def __getattr__(self,name):Poison.calls+=1;raise AssertionError()

class Tests(unittest.TestCase):
    def test_parent_deadline_denial_precedes_local_clock(self):
        r=object.__new__(m.ProtectedNativeMailboxReceiver);r._deadline_check=lambda:False
        with patch.object(m.ProtectedNativeMailboxReceiver,'_profile',return_value=None),self.assertRaises(ValueError):r._budget()
    def test_parent_deadline_requires_exact_true(self):
        for result in (None,1,'true'):
            r=object.__new__(m.ProtectedNativeMailboxReceiver);r._deadline_check=lambda:result
            with patch.object(m.ProtectedNativeMailboxReceiver,'_profile',return_value=None),self.assertRaises(ValueError):r._budget()
    def setUp(self):
        self.intent='a'*64;self.bind='b'*64
        self.header=dict(protocol='imortal-mailbox-input-v1',intent_ref=self.intent,binding_digest=self.bind,password_bytes=8)
        self.v=SimpleNamespace(policy='a'*64,image='b'*64,channel='c'*64)
        self.binding=dict(protocol='imortal-attested-channel-v1',origin='https://operator.example',release_digest='d'*64,policy_digest=self.v.policy,workload_digest=self.v.image,channel_spki_digest=self.v.channel,nonce='e'*64)
    def test_public_header_exact(self):self.assertEqual(m._header(bytearray(canonical(self.header)),self.intent,self.bind),8)
    def test_header_counts_and_scope(self):
        for key,value in [('password_bytes',True),('password_bytes',0),('password_bytes',513),('password_bytes',8.0),('password_bytes','8'),('protocol','imortal-uniswap-input-v1'),('intent_ref','c'*64),('binding_digest','c'*64)]:
            with self.subTest(key=key,value=value),self.assertRaises(Exception):m._header(bytearray(canonical({**self.header,key:value})),self.intent,self.bind)
    def test_header_missing_extra_duplicate_and_encoding(self):
        values=[bytearray(),bytearray(b'{}'),bytearray(canonical({**self.header,'extra':True})),bytearray(b'\xff'),bytearray(canonical(self.header).decode().encode('utf-16')),
                bytearray(canonical(self.header)[:-1]+b',"password_bytes":8}'),bytearray(b' '*65537)]
        for raw in values:
            with self.assertRaises(Exception):m._header(raw,self.intent,self.bind)
        with self.assertRaises(Exception):m._header(canonical(self.header),self.intent,self.bind)
    def test_public_binding_exact(self):self.assertEqual(m._binding(self.binding,'https://operator.example','d'*64,self.v),self.binding)
    def test_binding_scope_and_foreign_objects(self):
        Poison.calls=0
        values=[Foreign(self.binding),{**self.binding,'nonce':Poison()},{**self.binding,'origin':'https://attacker.example'}, {**self.binding,'extra':True}]
        for name in self.binding:
            values.append({k:v for k,v in self.binding.items() if k!=name})
        for value in values:
            with self.assertRaises(Exception):m._binding(value,'https://operator.example','d'*64,self.v)
        self.assertEqual(Poison.calls,0)
    def test_untyped_constructor_never_calls_foreign_hooks(self):
        Poison.calls=0
        for value in (None,{},Poison()):
            with self.assertRaises(CustodyDenied):m.ProtectedNativeMailboxReceiver(authority=value,inputs=Poison(),admission=Poison(),peer_authority=Poison(),origin='https://operator.example',release_digest='d'*64)
        self.assertEqual(Poison.calls,0)
    def reader(self,current=lambda:None):
        # Explicit public buffer-mechanics seam only. Never an accepted receiver.
        r=object.__new__(m.ProtectedNativeMailboxReceiver);r._current=current;r._channel=None;return r
    def test_public_partial_buffer_transfer_wipes_chunks(self):
        chunks=[bytearray(b'ab'),bytearray(b'cd')]
        with patch.object(m.NativeTlsHandoff,'read_owned',side_effect=chunks):result=self.reader()._read(4)
        self.assertEqual(result,bytearray(b'abcd'));self.assertTrue(all(not any(x) for x in chunks))
        result[:]=b'\0'*len(result)
    def test_denial_before_read_has_no_payload_access(self):
        def deny():raise ValueError()
        with patch.object(m.NativeTlsHandoff,'read_owned') as read,self.assertRaises(ValueError):self.reader(deny)._read(4)
        read.assert_not_called()
    def test_failed_transfer_wipes_returned_chunk(self):
        chunk=bytearray(b'public')
        with patch.object(m.NativeTlsHandoff,'read_owned',return_value=chunk),self.assertRaises(ValueError):self.reader()._read(4)
        self.assertFalse(any(chunk))
    def test_post_read_denial_wipes_chunk(self):
        calls=[]
        def current():
            calls.append(1)
            if len(calls)==2:raise ValueError()
        chunk=bytearray(b'ab')
        with patch.object(m.NativeTlsHandoff,'read_owned',return_value=chunk) as read,self.assertRaises(ValueError):self.reader(current)._read(4)
        self.assertEqual(read.call_count,1);self.assertFalse(any(chunk))
    def test_read_bounds(self):
        with patch.object(m.NativeTlsHandoff,'read_owned') as read:
            for size in (None,True,0,-1,65537):
                with self.assertRaises(ValueError):self.reader()._read(size)
        read.assert_not_called()
    def test_close_owner_and_idempotence(self):
        calls=[];r=object.__new__(m.ProtectedNativeMailboxReceiver)
        r._thread=threading.get_ident();r._closed=False;r._reference=None;r._completion=None;r._channel=None;r._methods=(None,lambda:calls.append(1))
        r.close();r.close();self.assertEqual(calls,[1])
    def test_foreign_worker_cannot_close_owner(self):
        r=object.__new__(m.ProtectedNativeMailboxReceiver);r._thread=-1
        with self.assertRaises(CustodyDenied):r.close()
        self.assertFalse(hasattr(r,'_closed'))

if __name__=='__main__':unittest.main(verbosity=2)
