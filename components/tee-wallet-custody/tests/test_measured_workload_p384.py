"""Synthetic P-384 TPM proofs; no hardware or production enrollment."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody.measured_workload import SignedWorkloadEnrollment,MeasuredWorkloadProof,P384_CHANNEL,P384_CREATION_CHANNEL,LEGACY_CHANNEL,TLS13_CHANNEL,_channel_public
from test_measured_workload import fixture

class P384Tests(unittest.TestCase):
    def setUp(self):
        self.root=ed25519.Ed25519PrivateKey.generate()
        self.ak=ec.generate_private_key(ec.SECP384R1())
        self.channel=ec.generate_private_key(ec.SECP384R1())
        self.binding,self.hardware,self.proof=fixture(self.root,self.ak,self.channel,channel_profile=P384_CHANNEL)
        self.current=True
        self.enrollment=SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(),current=lambda *_:self.current,channel_profile=P384_CHANNEL)
        self.verifier=MeasuredWorkloadProof(enrollment=self.enrollment)
    def verify(self,proof=None):
        return self.verifier.verify(self.proof if proof is None else proof,binding=self.binding,hardware=self.hardware,now=1000)
    def test_full_quote_certify_channel_proof(self):
        self.assertEqual(self.verify()['channel_spki_digest'],self.binding['channel_spki_digest'])
    def test_profiles_cannot_auto_upgrade_or_downgrade(self):
        for profile in (LEGACY_CHANNEL,TLS13_CHANNEL):
            v=MeasuredWorkloadProof(enrollment=SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(),current=lambda *_:True,channel_profile=profile))
            with self.assertRaises(CustodyDenied):v.verify(self.proof,binding=self.binding,hardware=self.hardware,now=1000)
        self.enrollment.channel_profile=TLS13_CHANNEL
        with self.assertRaises(CustodyDenied):self.verify()
    def test_all_signature_and_public_encodings_are_bound(self):
        for field in ('quote_signature_b64','certify_signature_b64','channel_signature_b64','channel_public_b64','quote_b64','certify_b64'):
            for alter in (lambda b:b+b'\0',lambda b:b[:3]+bytes([b[3]^1])+b[4:]):
                p=copy.deepcopy(self.proof);p[field]=base64.b64encode(alter(base64.b64decode(p[field]))).decode()
                with self.subTest(field=field),self.assertRaises(CustodyDenied):self.verify(p)
    def test_revocation_and_signed_profile_are_required(self):
        self.current=False
        with self.assertRaises(CustodyDenied):self.verify()
        self.current=True
        p=copy.deepcopy(self.proof);p['enrollment']['payload']['channel_signature_profile']=TLS13_CHANNEL
        p['enrollment']['signature']=base64.urlsafe_b64encode(self.root.sign(canonical(p['enrollment']['payload']))).decode().rstrip('=')
        with self.assertRaises(CustodyDenied):self.verify(p)
    def test_exact_curve_hash_attributes_policy_and_point(self):
        raw=base64.b64decode(self.proof['channel_public_b64']);auth=self.proof['enrollment']['payload']['channel_auth_policy']
        for offset in (0,2,7,10,45,47,49,51,53,57,105):
            bad=raw[:offset]+bytes([raw[offset]^1])+raw[offset+1:]
            with self.subTest(offset=offset),self.assertRaises(ValueError):_channel_public(bad,self.binding['channel_spki_digest'],auth,channel_profile=P384_CHANNEL)

class CreationTests(P384Tests):
    def setUp(self):
        super().setUp()
        self.binding,self.hardware,self.proof=fixture(self.root,self.ak,self.channel,channel_profile=P384_CREATION_CHANNEL)
        self.enrollment=SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(),current=lambda *_:self.current,channel_profile=P384_CREATION_CHANNEL)
        self.verifier=MeasuredWorkloadProof(enrollment=self.enrollment)
    def test_creation_hash_must_match_signed_enrollment(self):
        for value in ('0'*64,'f'*64):
            p=copy.deepcopy(self.proof);p['enrollment']['payload']['channel_creation_hash']=value
            p['enrollment']['signature']=base64.urlsafe_b64encode(self.root.sign(canonical(p['enrollment']['payload']))).decode().rstrip('=')
            with self.assertRaises(CustodyDenied):self.verify(p)
    def test_v3_cannot_be_relabelled_as_v4(self):
        _,_,p=fixture(self.root,self.ak,self.channel,channel_profile=P384_CHANNEL)
        with self.assertRaises(CustodyDenied):self.verify(p)
