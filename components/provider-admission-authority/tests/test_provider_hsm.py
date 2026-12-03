"""Synthetic keys in memory and fake KMS only; no credentials or live calls."""
import base64
import dataclasses
import hashlib
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from provider_authority import AdmissionAuthority,AdmissionDenied,Request,ProviderSigningApproval,GoogleHsmAdmissionSigner,WIRE,DOMAIN
from imortal_custody.google_hsm import GoogleHsmDigestSigner,crc32c
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils

VERSION='projects/imortal-test/locations/us-central1/keyRings/test/cryptoKeys/admission/cryptoKeyVersions/1'
PEER=b'p'*32
class Fixture:
    def __init__(self):
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.der=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.now=1001;self.tick=20.;self.claimed=False;self.claims=0;self.signs=0;self.provenances=0
        self.claim_result=None;self.provenance_ok=True;self.metadata_fault=None;self.response_fault=None
        self.metadata_expire=False;self.metadata_elapsed=False;self.sign_expire=False;self.sign_error=False
        self.request=Request(1,7,hashlib.sha256(self.der).digest(),b'w'*32,b'r'*32,b'c'*32,b'n'*32,1000)
        self.packet=WIRE.pack(b'IMPAQ001',*dataclasses.astuple(self.request))
        self.digest=hashlib.sha256(DOMAIN+self.packet[8:]+struct.pack('>QQI',1001,1015,1)).digest()
        self.signer=GoogleHsmDigestSigner(transport=self,version=VERSION,algorithm='EC_SIGN_P256_SHA256',public_key_der=self.der,verify_provenance=self.provenance)
        self.adapter=GoogleHsmAdmissionSigner(self.signer,VERSION,1,7,self.der,frozenset((PEER,)),self.claim,lambda:self.now,lambda:self.tick)
    def claim(self,version,request,peer,digest,expires):
        self.claims+=1
        assert version==VERSION and request==self.request and peer==PEER and expires==1015
        if self.claimed:return None
        self.claimed=True
        return self.claim_result if self.claim_result is not None else ProviderSigningApproval(1001,b'one-use-public-approval-proof')
    def provenance(self,fingerprint,authorization,digest):
        self.provenances+=1
        return self.provenance_ok and self.claimed and fingerprint==self.request.fingerprint.hex() and authorization==b'one-use-public-approval-proof' and digest==self.digest
    def exchange(self,version,operation,body=None):
        assert version==VERSION
        if operation=='metadata':
            if self.metadata_expire:self.now=1015
            if self.metadata_elapsed:self.tick+=15
            result=dict(name=VERSION,state='ENABLED',protectionLevel='HSM',algorithm='EC_SIGN_P256_SHA256')
            if self.metadata_fault:result.update(self.metadata_fault)
            return result
        assert operation=='sign' and set(body)=={'digest','digestCrc32c'}
        digest=base64.b64decode(body['digest']['sha256'],validate=True)
        assert digest==self.digest and body['digestCrc32c']==str(crc32c(digest))
        self.signs+=1
        if self.sign_error:raise RuntimeError('SENSITIVE_TEST_SENTINEL')
        signature=self.key.sign(digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        if self.sign_expire:self.now=1015
        result=dict(name=VERSION,protectionLevel='HSM',verifiedDigestCrc32c=True,signature=base64.b64encode(signature).decode(),signatureCrc32c=str(crc32c(signature)))
        if self.response_fault:result.update(self.response_fault)
        return result

class HsmTests(unittest.TestCase):
    def setUp(self):self.f=Fixture()
    def denied(self,digest=None,request=None,peer=PEER,expires=1015):
        with self.assertRaisesRegex(AdmissionDenied,'^PROVIDER_HSM_SIGNING_DENIED_OR_UNCERTAIN_DO_NOT_RETRY$') as caught:
            self.f.adapter(self.f.digest if digest is None else digest,self.f.request if request is None else request,peer,expires)
        self.assertNotIn('SENSITIVE_TEST_SENTINEL',str(caught.exception))
    def test_valid(self):
        signature=self.f.adapter(self.f.digest,self.f.request,PEER,1015)
        r,s=int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big')
        self.f.key.public_key().verify(utils.encode_dss_signature(r,s),self.f.digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        self.assertEqual(self.f.signs,1)
    def test_integrated_issuer(self):
        authority=AdmissionAuthority(1,7,self.f.der,frozenset((PEER,)),lambda *a:True,lambda *a:True,lambda *a:True,self.f.adapter,lambda:self.f.now,lambda:self.f.tick)
        self.assertEqual(len(authority.handle(self.f.packet,PEER)),96);self.assertEqual(self.f.signs,1)
    def test_replay(self):self.f.adapter(self.f.digest,self.f.request,PEER,1015);self.denied();self.assertEqual(self.f.signs,1)
    def test_arbitrary_digest(self):self.denied(digest=b'x'*32);self.assertTrue(self.f.claimed);self.assertEqual(self.f.signs,0)
    def test_bad_digest_type(self):self.denied(digest=bytearray(self.f.digest));self.assertEqual(self.f.claims,0)
    def test_wrong_peer(self):self.denied(peer=b'x'*32);self.assertEqual(self.f.claims,0)
    def test_cross_role(self):self.denied(request=dataclasses.replace(self.f.request,role=2));self.assertEqual(self.f.claims,0)
    def test_wrong_version(self):self.denied(request=dataclasses.replace(self.f.request,version=8));self.assertEqual(self.f.claims,0)
    def test_wrong_key(self):self.denied(request=dataclasses.replace(self.f.request,fingerprint=b'x'*32));self.assertEqual(self.f.claims,0)
    def test_zero_nonce(self):self.denied(request=dataclasses.replace(self.f.request,nonce=bytes(32)));self.assertEqual(self.f.claims,0)
    def test_wrong_expiry(self):self.denied(expires=1014);self.assertEqual(self.f.claims,0)
    def test_future_request(self):self.f.now=999;self.denied();self.assertEqual(self.f.claims,0)
    def test_expired(self):self.f.now=1015;self.denied();self.assertEqual(self.f.claims,0)
    def test_invalid_clock(self):self.f.now=True;self.denied();self.assertEqual(self.f.claims,0)
    def test_invalid_tick(self):self.f.tick=float('nan');self.denied();self.assertEqual(self.f.claims,0)
    def test_bad_claim(self):self.f.claim_result=True;self.denied();self.assertEqual(self.f.signs,0)
    def test_expiry_during_claim(self):
        original=self.f.claim
        def claim(*args):
            result=original(*args);self.f.now=1015;return result
        self.f.adapter=dataclasses.replace(self.f.adapter,claim_signing=claim)
        self.denied();self.assertEqual(self.f.signs,0)
    def test_clock_rollback_during_claim(self):
        original=self.f.claim
        def claim(*args):
            result=original(*args);self.f.now=1000;return result
        self.f.adapter=dataclasses.replace(self.f.adapter,claim_signing=claim)
        self.denied();self.assertEqual(self.f.signs,0)
    def test_monotonic_rollback_during_claim(self):
        original=self.f.claim
        def claim(*args):
            result=original(*args);self.f.tick=19.;return result
        self.f.adapter=dataclasses.replace(self.f.adapter,claim_signing=claim)
        self.denied();self.assertEqual(self.f.signs,0)
    def test_expiry_during_provenance(self):
        def verify(*args):self.f.now=1015;return True
        self.f.signer.verify_provenance=verify
        self.denied();self.assertEqual(self.f.signs,0)
    def test_wrong_issued_time(self):self.f.claim_result=ProviderSigningApproval(1000,b'proof');self.denied();self.assertEqual(self.f.signs,0)
    def test_bad_authorization(self):self.f.claim_result=ProviderSigningApproval(1001,b'');self.denied();self.assertEqual(self.f.signs,0)
    def test_provenance_denial(self):self.f.provenance_ok=False;self.denied();self.assertEqual(self.f.signs,0)
    def test_metadata_expiry_stops_before_sign(self):self.f.metadata_expire=True;self.denied();self.assertEqual(self.f.signs,0)
    def test_metadata_elapsed_stops_before_sign(self):self.f.metadata_elapsed=True;self.denied();self.assertEqual(self.f.signs,0)
    def test_software_key_denied(self):self.f.metadata_fault={'protectionLevel':'SOFTWARE'};self.denied();self.assertEqual(self.f.signs,0)
    def test_wrong_kms_key_denied(self):self.f.metadata_fault={'name':VERSION+'2'};self.denied();self.assertEqual(self.f.signs,0)
    def test_bad_response_integrity(self):self.f.response_fault={'signatureCrc32c':'0'};self.denied();self.assertEqual(self.f.signs,1)
    def test_late_signature_denied(self):self.f.sign_expire=True;self.denied();self.assertEqual(self.f.signs,1)
    def test_uncertain_failure_no_retry(self):self.f.sign_error=True;self.denied();self.denied();self.assertEqual(self.f.signs,1)
    def test_wrong_algorithm_enrollment(self):
        self.f.signer.algorithm='EC_SIGN_SECP256K1_SHA256'
        with self.assertRaisesRegex(AdmissionDenied,'^PROVIDER_HSM_ENROLLMENT_REQUIRED$'):dataclasses.replace(self.f.adapter)
    def test_wrong_kms_version_enrollment(self):
        with self.assertRaisesRegex(AdmissionDenied,'^PROVIDER_HSM_ENROLLMENT_REQUIRED$'):dataclasses.replace(self.f.adapter,kms_version=VERSION+'2')

if __name__=='__main__':unittest.main()
