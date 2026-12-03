"""I_Mortal immutable public verifier metadata; no private keys/signing/network."""
import hashlib,json,unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody.I_Mortal_public_signature_profile import P256SignatureProfile,ROLES

VERSION='projects/imortal-fixture/locations/us-central1/keyRings/public/cryptoKeys/checkpoint/cryptoKeyVersions/1'
FIXTURE=Path(__file__).with_name('fixtures')/'I_Mortal-authentication-v2-public-vectors.json'
PIN='a64a842eb03ae9110f86f0cc5c03df86bc8def48feaf90fafe71d275e39c8bd7'

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw=FIXTURE.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=PIN:raise AssertionError('PUBLIC_FIXTURE_CHANGED')
        document=json.loads(raw)
        if document['private_key_material'] is not False or document['trust_enrollment'] is not False:raise AssertionError('PUBLIC_FIXTURE_SCOPE_REQUIRED')
        cls.public=bytes.fromhex(document['vectors'][0]['args_hex'][4])
    def profile(self,role='checkpoint'):return P256SignatureProfile(public_key_der=self.public,version=VERSION,role=role)
    def test_all_four_roles_preserve_public_message_domain(self):
        for role in ROLES:
            with self.subTest(role=role):
                profile=self.profile(role)
                expected=canonical({'protocol':'imortal-protected-signature-v2','algorithm':'EC_SIGN_P256_SHA256',
                    'key_version':VERSION,'key_fingerprint':hashlib.sha256(self.public).hexdigest(),
                    'role':role,'payload_sha256':hashlib.sha256(b'PUBLIC PAYLOAD').hexdigest()})
                self.assertEqual(profile.message(b'PUBLIC PAYLOAD'),expected)
                self.assertEqual(profile.key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo),self.public)
    def test_public_identity_fields_cannot_be_reassigned(self):
        profile=self.profile();before=profile.message(b'PUBLIC PAYLOAD')
        for field,value in (('key',None),('version',VERSION[:-1]+'2'),('role','release'),('fingerprint','f'*64)):
            with self.subTest(field=field),self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_P256_SIGNATURE_PROFILE'):setattr(profile,field,value)
        self.assertEqual(profile.message(b'PUBLIC PAYLOAD'),before)
    def test_identity_fields_cannot_be_deleted(self):
        profile=self.profile()
        for field in ('key','version','role','fingerprint'):
            with self.subTest(field=field),self.assertRaises(CustodyDenied):delattr(profile,field)
        self.assertEqual(profile.role,'checkpoint')
    def test_no_instance_dictionary_or_method_replacement(self):
        profile=self.profile();self.assertFalse(hasattr(profile,'__dict__'))
        for field in ('verify','message','unreviewed'):
            with self.subTest(field=field),self.assertRaises(CustodyDenied):setattr(profile,field,lambda *_:None)
    def test_reinitialization_cannot_change_enrolled_identity(self):
        profile=self.profile();before=profile.message(b'PUBLIC PAYLOAD')
        with self.assertRaises(CustodyDenied):profile.__init__(public_key_der=self.public,version=VERSION[:-1]+'2',role='release')
        self.assertEqual(profile.message(b'PUBLIC PAYLOAD'),before)
    def test_active_or_mutable_inputs_denied_without_hooks(self):
        touched=[]
        class Poison:
            def __hash__(self):touched.append('hash');raise AssertionError()
            def __str__(self):touched.append('str');raise AssertionError()
            def __bytes__(self):touched.append('bytes');raise AssertionError()
        for change in ({'role':Poison()},{'version':Poison()},{'public_key_der':Poison()},{'public_key_der':bytearray(self.public)}):
            args={'public_key_der':self.public,'version':VERSION,'role':'checkpoint',**change}
            with self.assertRaises(CustodyDenied):P256SignatureProfile(**args)
        self.assertEqual(touched,[])
    def test_invalid_signatures_still_rejected(self):
        for signature in (bytes(64),bytes(63),bytes([255])*64):
            with self.assertRaises(ValueError):self.profile().verify(signature,b'PUBLIC PAYLOAD')

    def test_active_message_bytes_cannot_run_length_hooks(self):
        touched=[]
        class Active(bytes):
            def __len__(self):touched.append('len');return super().__len__()
        payload=Active(b'PUBLIC PAYLOAD');profile=self.profile()
        with self.assertRaises(ValueError):profile.message(payload)
        public_invalid_signature=(1).to_bytes(32,'big')*2
        with self.assertRaises(ValueError):profile.verify(public_invalid_signature,payload)
        self.assertEqual(touched,[])

    def test_active_signature_bytes_cannot_run_length_or_slice_hooks(self):
        touched=[]
        class Active(bytes):
            def __len__(self):touched.append('len');return super().__len__()
            def __getitem__(self,key):touched.append('slice');return super().__getitem__(key)
        with self.assertRaises(ValueError):self.profile().verify(Active(bytes(64)),b'PUBLIC PAYLOAD')
        self.assertEqual(touched,[])

    def test_empty_oversized_and_mutable_messages_still_deny(self):
        for payload in (b'',bytes(2_000_001),bytearray(b'PUBLIC'),memoryview(b'PUBLIC')):
            with self.subTest(kind=type(payload).__name__),self.assertRaises(ValueError):self.profile().message(payload)

if __name__=='__main__':unittest.main()
