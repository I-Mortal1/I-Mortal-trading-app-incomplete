"""I_Mortal public client-frame interoperability/denial tests only."""
from pathlib import Path
import importlib.util,sys,struct,unittest
from types import SimpleNamespace
from unittest.mock import Mock
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'components/tee-wallet-custody'))
package='imortal_native_mailbox_request_candidate'
spec=importlib.util.spec_from_file_location(package,Path(__file__).with_name('__init__.py'),submodule_search_locations=[str(Path(__file__).parent)])
p=importlib.util.module_from_spec(spec);sys.modules[package]=p;spec.loader.exec_module(p)
spec=importlib.util.spec_from_file_location(package+'.request',Path(__file__).with_name('request.py'))
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
from imortal_custody.common import canonical
class Poison:
    calls=0
    def __len__(self):Poison.calls+=1;raise AssertionError()
    def __getattr__(self,name):Poison.calls+=1;raise AssertionError()
class Tests(unittest.TestCase):
    def test_public_stream_partial_reads_exact_limits_and_wipes(self):
        chunks=[bytearray(b'\0\0'),bytearray(b'\0\3'),bytearray(b'ab'),bytearray(b'c')]
        reader=Mock(side_effect=chunks)
        result=m.read_public_frame(read_owned=reader,current=lambda:True)
        self.assertEqual(result,bytearray(b'\0\0\0\3abc'))
        self.assertEqual([c.args[0] for c in reader.call_args_list],[4,2,3,1])
        self.assertTrue(all(not any(c) for c in chunks));result[:]=b'\0'*len(result)
    def test_public_stream_invalid_length_never_requests_body(self):
        for size in (0,65537,2**32-1):
            chunk=bytearray(struct.pack('!I',size));reader=Mock(return_value=chunk)
            with self.assertRaises(m.CustodyDenied):m.read_public_frame(read_owned=reader,current=lambda:True)
            reader.assert_called_once_with(4);self.assertFalse(any(chunk))
    def test_public_stream_precheck_denial_does_not_read(self):
        reader=Mock()
        with self.assertRaises(m.CustodyDenied):m.read_public_frame(read_owned=reader,current=lambda:False)
        reader.assert_not_called()
    def test_public_stream_postcheck_denial_clears_chunk(self):
        chunk=bytearray(b'abcd');checks=iter([True,False]);reader=Mock(return_value=chunk)
        with self.assertRaises(m.CustodyDenied):m.read_public_frame(read_owned=reader,current=lambda:next(checks))
        self.assertFalse(any(chunk));reader.assert_called_once_with(4)
    def test_public_stream_oversized_chunk_cleared(self):
        chunk=bytearray(b'public');reader=Mock(return_value=chunk)
        with self.assertRaises(m.CustodyDenied):m.read_public_frame(read_owned=reader,current=lambda:True)
        self.assertFalse(any(chunk))
    def test_public_stream_empty_or_immutable_chunk_rejected(self):
        for value in (bytearray(),b'abcd',None):
            with self.assertRaises(m.CustodyDenied):m.read_public_frame(read_owned=lambda n:value,current=lambda:True)
    def test_public_stream_requires_exact_true(self):
        for value in (1,None,'true'):
            reader=Mock()
            with self.assertRaises(m.CustodyDenied):m.read_public_frame(read_owned=reader,current=lambda:value)
            reader.assert_not_called()
    def setUp(self):
        self.v=SimpleNamespace(policy='a'*64,image='b'*64,channel='c'*64)
        self.binding=dict(protocol='imortal-attested-channel-v1',origin='https://operator.example',policy_digest=self.v.policy,workload_digest=self.v.image,channel_spki_digest=self.v.channel,release_digest='d'*64,nonce='e'*64)
        self.value=dict(protocol='imortal-mailbox-attestation-request-v1',binding=self.binding)
    def frame(self,raw):return struct.pack('!I',len(raw))+raw
    def decode(self,frame):return m.decode_request_frame(frame,origin='https://operator.example',release='d'*64,verifier=self.v)
    def test_existing_client_wire_schema(self):
        raw=canonical(self.value);frame=self.frame(raw);self.assertEqual(self.decode(frame),self.binding)
    def test_owned_buffer_unchanged_and_result_detached(self):
        frame=bytearray(self.frame(canonical(self.value)));before=bytes(frame);result=self.decode(frame)
        result['nonce']='f'*64;self.assertEqual(bytes(frame),before);self.assertEqual(self.decode(frame),self.binding)
    def test_trailing_payload_rejected(self):
        with self.assertRaises(m.CustodyDenied):self.decode(self.frame(canonical(self.value))+b'public-extra')
    def test_truncated_prefix_and_payload(self):
        frame=self.frame(canonical(self.value))
        for n in (0,1,3,4,len(frame)-1):
            with self.assertRaises(m.CustodyDenied):self.decode(frame[:n])
    def test_zero_and_oversized_declarations(self):
        for n in (0,65537,2**32-1):
            with self.assertRaises(m.CustodyDenied):self.decode(struct.pack('!I',n)+b'{}')
    def test_duplicates_extra_and_wrong_domain(self):
        raws=[canonical(self.value)[:-1]+b',"protocol":"imortal-mailbox-attestation-request-v1"}',canonical({**self.value,'extra':True}),canonical({**self.value,'protocol':'imortal-uniswap-attestation-request-v1'}),b'{}']
        for raw in raws:
            with self.assertRaises(m.CustodyDenied):self.decode(self.frame(raw))
    def test_invalid_encodings(self):
        for raw in (b'\xff',canonical(self.value).decode().encode('utf-16')):
            with self.assertRaises(m.CustodyDenied):self.decode(self.frame(raw))
    def test_binding_scope_mismatch(self):
        for name in self.binding:
            raw=canonical({**self.value,'binding':{**self.binding,name:'wrong'}})
            with self.assertRaises(m.CustodyDenied):self.decode(self.frame(raw))
    def test_foreign_input_never_invokes_hooks(self):
        Poison.calls=0
        for value in (Poison(),None,{},memoryview(b'{}')):
            with self.assertRaises(m.CustodyDenied):self.decode(value)
        self.assertEqual(Poison.calls,0)
    def test_error_text_is_fixed(self):
        with self.assertRaisesRegex(m.CustodyDenied,'^NATIVE_MAILBOX_PUBLIC_REQUEST_REJECTED$'):self.decode(self.frame(b'not JSON'))
if __name__=='__main__':unittest.main()
