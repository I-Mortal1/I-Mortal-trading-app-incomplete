"""Synthetic native recipient/device keys and mocked SNP; no live credentials."""
import base64,hashlib
from copy import deepcopy
import unittest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import test_initial_session as initial
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.native_session_envelope import PROOF_DOMAIN,KEY_DOMAIN
class NativeDeliveryTests(initial.InitialSessionTests):
    def recipient(self,issuer):
        key=ec.generate_private_key(ec.SECP256R1())
        row=self.registry._load(self.original)
        event,_=issuer.sessions._load(self.subject['session_ref'])
        request=dict(protocol='imortal-native-session-recipient-v1',subject=deepcopy(self.subject),session_commit_digest=digest(event),
            device_fingerprint=row['public_key_fingerprint'],recipient_spki=base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode(),
            recipient_nonce='f'*64,expires_at=self.now+10)
        proof=self.sign(self.keys[self.original],PROOF_DOMAIN+canonical(request))
        return key,request,proof
    def ready(self):
        issuer,_=self.admit();self.persist(issuer);return issuer
    def test_native_ciphertext_handoff_and_token_wipe(self):
        issuer=self.ready();recipient,request,proof=self.recipient(issuer);secret=bytes(issuer._token);owned=issuer._token
        envelope=issuer.seal_native_delivery(request=request,device_signature=proof)
        self.assertEqual(owned,b'\0'*32);self.assertNotIn(secret,canonical(envelope))
        sender=serialization.load_der_public_key(base64.b64decode(envelope['sender_spki']))
        shared=recipient.exchange(ec.ECDH(),sender)
        derived=HKDF(algorithm=hashes.SHA256(),length=32,salt=bytes.fromhex(digest(request)),info=KEY_DOMAIN).derive(shared)
        header={k:envelope[k] for k in ('protocol','request_digest','sender_spki')}
        actual=AESGCM(derived).decrypt(base64.b64decode(envelope['nonce']),base64.b64decode(envelope['ciphertext']),canonical(header))
        self.assertEqual(actual,secret)
        with self.assertRaises(CustodyDenied):issuer.seal_native_delivery(request=request,device_signature=proof)
    def test_delivery_wrong_device_proof_denied_and_wiped(self):
        issuer=self.ready();_,request,_=self.recipient(issuer);owned=issuer._token
        proof=self.sign(self.keys[self.extra],PROOF_DOMAIN+canonical(request))
        with self.assertRaises(CustodyDenied):issuer.seal_native_delivery(request=request,device_signature=proof)
        self.assertEqual(owned,b'\0'*32)
    def test_changed_recipient_is_not_authorized_by_original_signature(self):
        issuer=self.ready();_,request,proof=self.recipient(issuer);other=ec.generate_private_key(ec.SECP256R1())
        request['recipient_spki']=base64.b64encode(other.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        with self.assertRaises(CustodyDenied):issuer.seal_native_delivery(request=request,device_signature=proof)
    def test_delivery_requires_persisted_state(self):
        issuer,_=self.admit();owned=issuer._token
        with self.assertRaises(CustodyDenied):issuer.seal_native_delivery(request={},device_signature=b'')
        self.assertEqual(owned,b'\0'*32)
    def test_expired_recipient_denied(self):
        issuer=self.ready();_,request,proof=self.recipient(issuer);self.now+=10
        with self.assertRaises(CustodyDenied):issuer.seal_native_delivery(request=request,device_signature=proof)
    def test_workload_profile_change_blocks_sealing_and_wipes_token(self):
        from unittest.mock import patch
        issuer=self.ready();_,request,proof=self.recipient(issuer);owned=issuer._token
        self.verifier.image='0'*64;self.collector.collect.reset_mock()
        with patch('imortal_custody.native_session_envelope.seal_session_token') as seal:
            with self.assertRaises(CustodyDenied):issuer.seal_native_delivery(request=request,device_signature=proof)
            seal.assert_not_called()
        self.assertEqual(owned,b'\0'*32);self.collector.collect.assert_not_called()
    def test_coordinated_channel_change_blocks_native_handoff(self):
        issuer=self.ready();_,request,proof=self.recipient(issuer);owned=issuer._token
        self.verifier.channel='0'*64;self.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):issuer.seal_native_delivery(request=request,device_signature=proof)
        self.assertEqual(owned,b'\0'*32)
    def test_channel_revocation_denies_handoff(self):
        issuer=self.ready();_,request,proof=self.recipient(issuer);self.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):issuer.seal_native_delivery(request=request,device_signature=proof)
if __name__=='__main__':unittest.main()
