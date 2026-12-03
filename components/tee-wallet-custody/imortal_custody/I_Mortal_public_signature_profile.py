"""I_Mortal public P256 verification profile; no transport, credentials or signer."""
import hashlib
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from .common import CustodyDenied,canonical
from .kms_resource import VERSION
ORDERS={'secp256r1':0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551}
ROLES=frozenset(('root-receipt','checkpoint','release','transaction-inspection'))
class P256SignatureProfile:
    """Explicit v2 trust profile; never auto-detect a signature algorithm.

    The signed domain includes the role and immutable KMS key version. Existing
    semantic payload schemas stay unchanged; v1 Ed25519 trust is not a fallback.
    """
    __slots__=('key','version','role','fingerprint')
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_P256_SIGNATURE_PROFILE')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_P256_SIGNATURE_PROFILE')
    def __init__(self, *, public_key_der, version, role):
        if any(hasattr(self,name) for name in P256SignatureProfile.__slots__):raise CustodyDenied('IMMUTABLE_P256_SIGNATURE_PROFILE')
        try:
            if (type(public_key_der) is not bytes or not 1<=len(public_key_der)<=4096
                    or type(version) is not str or type(role) is not str):raise ValueError()
            key=serialization.load_der_public_key(public_key_der)
            if not isinstance(key,ec.EllipticCurvePublicKey) or key.curve.name!='secp256r1' or not VERSION.fullmatch(version) or role not in ROLES: raise ValueError()
            object.__setattr__(self,'key',key);object.__setattr__(self,'version',version)
            object.__setattr__(self,'role',role)
            object.__setattr__(self,'fingerprint',hashlib.sha256(public_key_der).hexdigest())
        except Exception: raise CustodyDenied('PINNED_P256_PROFILE_REQUIRED') from None
    def message(self, payload):
        if type(payload) is not bytes or not 1<=len(payload)<=2_000_000: raise ValueError()
        return canonical({'protocol':'imortal-protected-signature-v2','algorithm':'EC_SIGN_P256_SHA256',
            'key_version':self.version,'key_fingerprint':self.fingerprint,'role':self.role,
            'payload_sha256':hashlib.sha256(payload).hexdigest()})
    def verify(self, signature, message):
        if type(signature) is not bytes or type(message) is not bytes or len(signature)!=64: raise ValueError()
        r,s=int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big')
        order=ORDERS['secp256r1']
        if not 0<r<order or not 0<s<=order//2: raise ValueError()
        self.key.verify(utils.encode_dss_signature(r,s), self.message(message), ec.ECDSA(hashes.SHA256()))

