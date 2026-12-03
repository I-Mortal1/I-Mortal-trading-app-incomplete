"""I_Mortal public native wire shape and binding tests; no authority."""
import json
import struct
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.treasury_jit_intent import ROLES
from imortal_custody.treasury_jit_native_wire import ROLE_IDS, encode_public_native_jit_request


class Tests(unittest.TestCase):
    def sample(self):
        return dict(protocol='imortal-treasury-jit-intent-v1',tenant='tenant-1',account='account-1',device='device-1',session='session-1',provider='provider-1',network='eip155:1',audience='manual-signer-1',role='manual_wallet',immutable_key_version='1'*64,exact_operation_digest='2'*64,consent='3'*64,nonce='4'*64,authority_epoch=7,issued_at=1000,expiry=1060)
    def encode(self,v): return encode_public_native_jit_request(json.dumps(v).encode('ascii'),now=1001)
    def test_roles_header_and_exact_size(self):
        self.assertEqual(ROLE_IDS,('manual_wallet','agent_trade','device_approval','account_authentication','device_linking','recovery','shared_custody','root_authority','release_approval','checkpoint','transport_identity'))
        self.assertEqual(set(ROLE_IDS),set(ROLES)); self.assertEqual(len(ROLE_IDS),11)
        for index,role in enumerate(ROLE_IDS,1):
            value=self.sample(); value['role']=role; wire=self.encode(value)
            self.assertEqual(len(wire),392)
            self.assertEqual(struct.unpack('>8sIIQQQ',wire[:40]),(b'IMJIT001',index,0,7,1000,1060))
            self.assertEqual(wire[264:],bytes.fromhex('1'*64+'2'*64+'3'*64+'4'*64))
    def test_identity_fields_are_domain_separated(self):
        value=self.sample()
        for name in ('tenant','account','device','session','provider','network','audience'): value[name]='same-public-label'
        wire=self.encode(value)
        hashes=[wire[40+i*32:72+i*32] for i in range(7)]
        self.assertEqual(len(set(hashes)),7)
        changed=dict(value); changed['account']='different-label'
        other=self.encode(changed)
        self.assertNotEqual(wire[72:104],other[72:104])
        self.assertEqual(wire[:72],other[:72]); self.assertEqual(wire[104:],other[104:])
    def test_invalid_or_expired_intent_cannot_encode(self):
        for raw in (b'{}',b'null',b' '*4097):
            with self.assertRaises(CustodyDenied): encode_public_native_jit_request(raw,now=1001)
        raw=json.dumps(self.sample()).encode('ascii')
        with self.assertRaises(CustodyDenied): encode_public_native_jit_request(raw,now=1060)


if __name__=='__main__': unittest.main()
