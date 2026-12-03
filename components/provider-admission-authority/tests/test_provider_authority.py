"""Synthetic in-memory keys/claims only; never a production authority ledger."""
import dataclasses
import hashlib
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from provider_authority import AdmissionAuthority,AdmissionDenied,WIRE,DOMAIN,ORDER
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils

PEER=b'p'*32
class Fixture:
    def __init__(self,role=1):
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.der=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.now=1001;self.tick=20.0;self.clocks=0;self.ticks=0;self.currents=0;self.signs=0;self.claimed=False
        self.revoke=0;self.approval=True;self.claim_ok=True;self.sign_error=False;self.bad_signature=False;self.high_s=False;self.rollback=False;self.elapsed=False
        self.authority=AdmissionAuthority(role,7,self.der,frozenset((PEER,)),self.authorize,self.current,self.claim,self.sign,self.clock,self.monotonic)
        self.packet=WIRE.pack(b'IMPAQ001',role,7,hashlib.sha256(self.der).digest(),b'w'*32,bytes([role+1])*32,bytes([role+3])*32,b'n'*32,1000)
    def authorize(self,request,peer):return self.approval
    def current(self,request,peer):self.currents+=1;return self.currents!=self.revoke
    def claim(self,request,peer,digest,expires):
        assert len(digest)==32 and peer==PEER and expires==1015
        if self.claimed or not self.claim_ok:return False
        self.claimed=True;return True
    def clock(self):
        self.clocks+=1
        return 1000 if self.rollback and self.clocks>1 else self.now
    def monotonic(self):
        self.ticks+=1
        return self.tick+16 if self.elapsed and self.ticks>1 else self.tick
    def sign(self,digest,request,peer,expires):
        self.signs+=1
        if self.sign_error:raise RuntimeError('SENSITIVE_TEST_SENTINEL')
        der=self.key.sign(digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r,s=utils.decode_dss_signature(der);s=min(s,ORDER-s)
        if self.high_s:s=ORDER-s
        signature=r.to_bytes(32,'big')+s.to_bytes(32,'big')
        return bytes(64) if self.bad_signature else signature

class AuthorityTests(unittest.TestCase):
    def setUp(self):self.f=Fixture()
    def denied(self,packet=None,peer=PEER):
        with self.assertRaisesRegex(AdmissionDenied,'^PROVIDER_ADMISSION_DENIED_OR_UNCERTAIN$'):
            self.f.authority.handle(self.f.packet if packet is None else packet,peer)
    def test_valid(self):
        receipt=self.f.authority.handle(self.f.packet,PEER)
        self.assertEqual(len(receipt),96);self.assertEqual(struct.unpack('>8sIIQQ',receipt[:32]),(b'IMPA0001',1,1,1001,1015));self.assertEqual(self.f.signs,1)
    def test_replay(self):self.f.authority.handle(self.f.packet,PEER);self.denied();self.assertEqual(self.f.signs,1)
    def test_unknown_peer(self):self.denied(peer=b'x'*32);self.assertEqual(self.f.signs,0)
    def test_peer_type(self):self.denied(peer=bytearray(PEER))
    def test_short_frame(self):self.denied(self.f.packet[:-1])
    def test_long_frame(self):self.denied(self.f.packet+b'x')
    def test_packet_type(self):self.denied(bytearray(self.f.packet))
    def test_magic(self):self.denied(b'X'+self.f.packet[1:])
    def test_role(self):self.denied(self.f.packet[:8]+struct.pack('>I',2)+self.f.packet[12:])
    def test_version(self):self.denied(self.f.packet[:12]+struct.pack('>Q',8)+self.f.packet[20:])
    def test_fingerprint(self):self.denied(self.f.packet[:20]+b'x'*32+self.f.packet[52:])
    def test_zero_bindings(self):
        for offset in (52,84,116,148):
            with self.subTest(offset=offset):self.denied(self.f.packet[:offset]+bytes(32)+self.f.packet[offset+32:])
    def test_future_request(self):self.f.now=999;self.denied()
    def test_expired(self):self.f.now=1015;self.denied()
    def test_clock_rollback(self):self.f.rollback=True;self.denied()
    def test_monotonic_deadline(self):self.f.elapsed=True;self.denied()
    def test_invalid_clock_type(self):self.f.now=True;self.denied()
    def test_invalid_monotonic(self):self.f.tick=float('nan');self.denied()
    def test_denied_workload(self):self.f.approval=False;self.denied();self.assertFalse(self.f.claimed);self.assertEqual(self.f.signs,0)
    def test_truthy_is_not_approval(self):self.f.approval=1;self.denied()
    def test_unknown_or_used_challenge(self):self.f.claim_ok=False;self.denied();self.assertEqual(self.f.signs,0)
    def test_early_revocation(self):self.f.revoke=1;self.denied();self.assertEqual(self.f.signs,0)
    def test_revocation_after_claim(self):self.f.revoke=2;self.denied();self.assertTrue(self.f.claimed);self.assertEqual(self.f.signs,0)
    def test_revocation_after_sign(self):self.f.revoke=3;self.denied();self.assertTrue(self.f.claimed);self.assertEqual(self.f.signs,1)
    def test_signer_error_burns_claim(self):
        self.f.sign_error=True;self.denied();self.assertTrue(self.f.claimed);self.f.sign_error=False;self.denied();self.assertEqual(self.f.signs,1)
    def test_wrong_signature(self):self.f.bad_signature=True;self.denied();self.assertTrue(self.f.claimed)
    def test_high_s_signature(self):self.f.high_s=True;self.denied()
    def test_frozen_config(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):self.f.authority.version=8
    def test_empty_clients(self):
        with self.assertRaises(AdmissionDenied):dataclasses.replace(self.f.authority,enrolled_clients=frozenset())
    def test_missing_port(self):
        with self.assertRaises(AdmissionDenied):dataclasses.replace(self.f.authority,claim_challenge=None)
    def test_wrong_curve(self):
        key=ec.generate_private_key(ec.SECP256K1());der=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(AdmissionDenied):dataclasses.replace(self.f.authority,public_der=der)
    def test_trailing_der(self):
        with self.assertRaises(AdmissionDenied):dataclasses.replace(self.f.authority,public_der=self.f.der+b'x')

def emit_public_fixture(path):
    fixtures=[Fixture(1),Fixture(2)];data=bytearray(b'IMPAFX01')
    for f in fixtures:data.extend(struct.pack('>H',len(f.der))+f.der)
    for f in fixtures:data.extend(f.packet)
    for f in fixtures:data.extend(f.authority.handle(f.packet,PEER))
    with Path(path).open('xb') as output:output.write(data)

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--emit-public-fixture':emit_public_fixture(sys.argv[2])
    else:unittest.main()
