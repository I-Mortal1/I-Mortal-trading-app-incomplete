"""Native-only P-256 ECDH / HKDF-SHA256 / AES-256-GCM session handoff.

This is an encryption primitive, NOT transport attestation or a login issuer.
The registered signing key authenticates a separate ephemeral encryption key.
It is never reused for ECDH and no private device/wallet key is received.
"""
import base64,hashlib
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import os
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json

PROOF_DOMAIN=b'I-MORTAL:NATIVE-SESSION-RECIPIENT:V1\n'
KEY_DOMAIN=b'I-MORTAL:NATIVE-SESSION-TOKEN:V1\0'
PROTOCOL='imortal-native-session-envelope-v1'


def recipient_key(request,*,now):
    request=snapshot_public_json(request)
    if (type(request) is not dict or set(request)!={'protocol','subject','session_commit_digest','device_fingerprint',
            'recipient_spki','recipient_nonce','expires_at'} or request['protocol']!='imortal-native-session-recipient-v1'
            or type(request['subject']) is not dict or set(request['subject'])!={'account_ref','device_ref','session_ref','grant_ref'}
            or type(now) is not int or type(request['expires_at']) is not int or not 0<=now<request['expires_at']<=now+60):raise ValueError()
    for value in (*request['subject'].values(),request['session_commit_digest'],request['device_fingerprint'],request['recipient_nonce']):hex_digest(value)
    if type(request['recipient_spki']) is not str or len(request['recipient_spki'])>256:raise ValueError()
    spki=base64.b64decode(request['recipient_spki'],validate=True)
    key=serialization.load_der_public_key(spki)
    if (not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1)
            or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=spki):raise ValueError()
    return key


def seal_session_token(*,token,request,device_spki,device_signature,authorize,clock):
    shared=derived=None
    try:
        request=snapshot_public_json(request)
        if type(token) is not bytearray or len(token)!=32:raise ValueError()
        if type(device_spki) is not bytes or not 1<=len(device_spki)<=256:raise ValueError()
        if type(device_signature) is not bytes or len(device_signature)!=64:raise ValueError()
        if not callable(authorize) or authorize() is not True:raise ValueError()
        if type(token) is not bytearray or len(token)!=32:raise ValueError()
        recipient=recipient_key(request,now=clock())
        identity=serialization.load_der_public_key(device_spki)
        if (not isinstance(identity,ec.EllipticCurvePublicKey) or not isinstance(identity.curve,ec.SECP256R1)
                or base64.b64encode(device_spki).decode()==request['recipient_spki']
                or hashlib.sha256(device_spki).hexdigest()!=request['device_fingerprint']
                or type(device_signature) is not bytes or len(device_signature)!=64):raise ValueError()
        r=int.from_bytes(device_signature[:32],'big');s=int.from_bytes(device_signature[32:],'big')
        identity.verify(encode_dss_signature(r,s),PROOF_DOMAIN+canonical(request),ec.ECDSA(hashes.SHA256()))
        if authorize() is not True:raise ValueError()
        sender=ec.generate_private_key(ec.SECP256R1())
        sender_spki=sender.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        header=dict(protocol=PROTOCOL,request_digest=digest(request),sender_spki=base64.b64encode(sender_spki).decode())
        shared=bytearray(sender.exchange(ec.ECDH(),recipient))
        derived=bytearray(HKDF(algorithm=hashes.SHA256(),length=32,salt=bytes.fromhex(digest(request)),info=KEY_DOMAIN).derive(shared))
        nonce=os.urandom(12)
        ciphertext=AESGCM(derived).encrypt(nonce,token,canonical(header))
        recipient_key(request,now=clock())
        if authorize() is not True:raise ValueError()
        return {**header,'nonce':base64.b64encode(nonce).decode(),'ciphertext':base64.b64encode(ciphertext).decode()}
    except Exception:raise CustodyDenied('NATIVE_SESSION_SEAL_DENIED') from None
    finally:
        for value in (shared,derived):
            if value is not None:value[:]=b'\0'*len(value)
