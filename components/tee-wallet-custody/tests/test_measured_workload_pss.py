"""Explicit TLS 1.3 channel profile; software TPM wire fixtures, no hardware."""
import base64
import copy
import struct
import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding,ed25519
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody.measured_workload import SignedWorkloadEnrollment,MeasuredWorkloadProof,TLS13_CHANNEL,LEGACY_CHANNEL,_channel_public
import test_measured_workload as fixtures


class PssProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=ed25519.Ed25519PrivateKey.generate()
        cls.ak=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.channel=rsa.generate_private_key(public_exponent=65537,key_size=3072)

    def setUp(self):
        self.binding,self.hardware,self.proof=fixtures.fixture(self.root,self.ak,self.channel,channel_profile=TLS13_CHANNEL)
        self.enrollment=SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(),current=lambda *_:True,channel_profile=TLS13_CHANNEL)
        self.verifier=MeasuredWorkloadProof(enrollment=self.enrollment)

    def verify(self,proof=None):
        return self.verifier.verify(self.proof if proof is None else proof,binding=self.binding,hardware=self.hardware,now=1000)

    def test_v2_pss_proof_retains_pcr_certify_and_request_bindings(self):
        self.assertEqual(self.verify()['channel_spki_digest'],self.binding['channel_spki_digest'])
        for field in ('quote_b64','certify_b64','channel_signature_b64'):
            bad=copy.deepcopy(self.proof);bad[field]=fixtures.b64(b'invalid')
            with self.assertRaises(CustodyDenied):self.verify(bad)

    def test_no_legacy_downgrade_or_automatic_profile_upgrade(self):
        _,_,legacy=fixtures.fixture(self.root,self.ak,self.channel)
        with self.assertRaises(CustodyDenied):self.verify(legacy)
        verifier=MeasuredWorkloadProof(enrollment=SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(),current=lambda *_:True))
        with self.assertRaises(CustodyDenied):verifier.verify(self.proof,binding=self.binding,hardware=self.hardware,now=1000)

    def test_key_scheme_and_exact_pss_salt_length_are_required(self):
        raw=bytearray(base64.b64decode(self.proof['channel_public_b64']))
        policy=self.proof['enrollment']['payload']['channel_auth_policy']
        _channel_public(bytes(raw),self.binding['channel_spki_digest'],policy,channel_profile=TLS13_CHANNEL)
        struct.pack_into('>H',raw,44,0x0014)
        with self.assertRaises(ValueError):_channel_public(bytes(raw),self.binding['channel_spki_digest'],policy,channel_profile=TLS13_CHANNEL)
        commitment=canonical(dict(protocol='imortal-snp-workload-proof-v2',binding=self.binding,report_sha256=self.hardware['report_sha256']))
        for scheme in (padding.PKCS1v15(),padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=64)):
            bad=copy.deepcopy(self.proof);bad['channel_signature_b64']=fixtures.b64(self.channel.sign(commitment,scheme,hashes.SHA256()))
            with self.assertRaises(CustodyDenied):self.verify(bad)

    def test_signed_enrollment_must_name_the_exact_profile(self):
        bad=copy.deepcopy(self.proof);bad['enrollment']['payload']['channel_signature_profile']=LEGACY_CHANNEL
        bad['enrollment']['signature']=base64.urlsafe_b64encode(self.root.sign(canonical(bad['enrollment']['payload']))).decode().rstrip('=')
        with self.assertRaises(CustodyDenied):self.verify(bad)

    def test_rebinding_profile_or_authority_is_rejected(self):
        self.enrollment.channel_profile=LEGACY_CHANNEL
        with self.assertRaises(CustodyDenied):self.verify()
        self.enrollment.channel_profile=TLS13_CHANNEL;self.enrollment.current=lambda *_:True
        with self.assertRaises(CustodyDenied):self.verify()

    def test_revocation_callback_cannot_change_the_profile_during_verification(self):
        def current(*_):
            authority.channel_profile=LEGACY_CHANNEL
            return True
        authority=SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(),current=current,channel_profile=TLS13_CHANNEL)
        with self.assertRaises(CustodyDenied):MeasuredWorkloadProof(enrollment=authority).verify(self.proof,binding=self.binding,hardware=self.hardware,now=1000)
