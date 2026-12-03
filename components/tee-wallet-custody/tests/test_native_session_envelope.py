"""Public synthetic test vector, never live keys/tokens."""
import base64,json,unittest
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from imortal_custody.native_session_envelope import seal_session_token,PROOF_DOMAIN
from imortal_custody.common import CustodyDenied,canonical,digest
class Tests(unittest.TestCase):
    def setUp(self):
        vector=json.loads((Path(__file__).resolve().parents[2]/'native-device-session-tests/native-session-envelope.fixture.json').read_text())
        self.request=json.loads(base64.b64decode(vector['request_b64']));self.key=ec.derive_private_key(11,ec.SECP256R1())
        self.spki=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    def seal(self,authorize=lambda:True,now=1700000000,proof=None):
        if proof is None:
            r,s=decode_dss_signature(self.key.sign(PROOF_DOMAIN+canonical(self.request),ec.ECDSA(hashes.SHA256())))
            proof=r.to_bytes(32,'big')+s.to_bytes(32,'big')
        return seal_session_token(token=bytearray(range(32)),request=self.request,device_spki=self.spki,device_signature=proof,authorize=authorize,clock=lambda:now)
    def test_valid(self):self.assertEqual(len(base64.b64decode(self.seal()['ciphertext'])),48)
    def test_no_authorizer(self):
        with self.assertRaises(CustodyDenied):self.seal(authorize=None)
    def test_same_signing_and_encryption_key(self):
        self.request['recipient_spki']=base64.b64encode(self.spki).decode()
        with self.assertRaises(CustodyDenied):self.seal()
    def test_expired(self):
        with self.assertRaises(CustodyDenied):self.seal(now=1700000060)
    def test_extra_field(self):
        self.request['extra']=True
        with self.assertRaises(CustodyDenied):self.seal()
    def test_wrong_curve(self):
        self.request['recipient_spki']=base64.b64encode(ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        with self.assertRaises(CustodyDenied):self.seal()
    def test_long_expiry(self):
        self.request['expires_at']+=1
        with self.assertRaises(CustodyDenied):self.seal()
    def test_bad_proof(self):
        with self.assertRaises(CustodyDenied):self.seal(proof=b'x')
    def test_revoked_during_seal(self):
        calls=0
        def authorize():
            nonlocal calls
            calls+=1;return calls<3
        with self.assertRaises(CustodyDenied):self.seal(authorize=authorize)
    def test_input_snapshot(self):
        expected=digest(self.request)
        def authorize():self.request['subject']['account_ref']='0'*64;return True
        self.assertEqual(self.seal(authorize=authorize)['request_digest'],expected)
if __name__=='__main__':unittest.main()
