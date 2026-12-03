"""I_Mortal public-only parser/expiry checks; no private keys or signing."""
import base64
import hashlib
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'components/tee-wallet-custody'))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from public_verification import _public
from imortal_custody.device_registry import ProtectedDeviceRegistry
from imortal_custody.native_session_envelope import recipient_key
from imortal_custody.common import CustodyDenied

# Public SPKI encoding of the standard P-256 generator, no scalar/key generation.
SPKI=bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004'
    '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
    '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5')

class Tests(unittest.TestCase):
    def request(self):
        return dict(protocol='imortal-native-session-recipient-v1',
            subject={key:'1'*64 for key in ('account_ref','device_ref','session_ref','grant_ref')},
            session_commit_digest='2'*64,device_fingerprint='3'*64,
            recipient_spki=base64.b64encode(SPKI).decode(),recipient_nonce='4'*64,expires_at=1060)

    def test_public_only_parsers_accept_same_canonical_point(self):
        key=_public(SPKI)
        registered,fingerprint=ProtectedDeviceRegistry.public_key(base64.b64encode(SPKI).decode())
        self.assertEqual(key.public_numbers(),registered.public_numbers())
        self.assertEqual(fingerprint,hashlib.sha256(SPKI).hexdigest())

    def test_public_verifier_rejects_empty_oversize_and_nonbytes(self):
        for value in (b'',b'X'*4097,'public',bytearray(SPKI),None):
            with self.subTest(kind=type(value).__name__),self.assertRaises(ValueError):_public(value)

    def test_trailing_bytes_cannot_change_canonical_spki(self):
        for suffix in (b'\0',b'public-tail'):
            with self.assertRaises(ValueError):_public(SPKI+suffix)
            with self.assertRaises((ValueError,CustodyDenied)):ProtectedDeviceRegistry.public_key(base64.b64encode(SPKI+suffix).decode())

    def test_registry_rejects_noncanonical_or_malformed_base64(self):
        encoded=base64.b64encode(SPKI).decode()
        for value in ('',encoded+'\n','!', 'X'*257):
            with self.subTest(kind=len(value)),self.assertRaises((ValueError,CustodyDenied)):ProtectedDeviceRegistry.public_key(value)

    def test_recipient_accepts_public_point_at_sixty_second_limit(self):
        self.assertEqual(recipient_key(self.request(),now=1000).public_numbers(),_public(SPKI).public_numbers())

    def test_recipient_rejects_expired_extended_or_noninteger_deadline(self):
        for expiry in (999,1000,1061,3600,True,1060.0):
            request=self.request();request['expires_at']=expiry
            with self.subTest(expiry=expiry),self.assertRaises((ValueError,CustodyDenied)):recipient_key(request,now=1000)
        for now in (True,1000.0,-1):
            with self.assertRaises(ValueError):recipient_key(self.request(),now=now)

    def test_recipient_rejects_unknown_fields_bad_identity_or_protocol(self):
        for field,value in (('protocol','caller-selected'),('recipient_nonce','bad'),('extra',True)):
            request=self.request();request[field]=value
            with self.assertRaises((ValueError,CustodyDenied)):recipient_key(request,now=1000)
        request=self.request();request['subject']['account_ref']='not-an-account'
        with self.assertRaises((ValueError,CustodyDenied)):recipient_key(request,now=1000)

    def test_active_public_input_rejected_without_conversion_hooks(self):
        calls=[]
        class Active:
            def __str__(self):calls.append('str');raise AssertionError()
            def __bytes__(self):calls.append('bytes');raise AssertionError()
        for parse in (_public,ProtectedDeviceRegistry.public_key):
            with self.assertRaises((ValueError,CustodyDenied)):parse(Active())
        request=self.request();request['recipient_spki']=Active()
        with self.assertRaises((ValueError,CustodyDenied)):recipient_key(request,now=1000)
        self.assertEqual(calls,[])

if __name__=='__main__':unittest.main()
