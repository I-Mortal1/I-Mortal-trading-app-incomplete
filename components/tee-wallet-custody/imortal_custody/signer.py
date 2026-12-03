"""Sign-only PKCS#11 adapter. No generate/import/export/unwrap operations.

The injected session/provenance checker is a protected deployment dependency,
not request data. Production library loading pins the installed module first.
"""
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from .common import CustodyDenied
from .treasury_jit import require_accepted_treasury_jit_signing

ORDERS={'secp256k1':0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,'secp256r1':0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551}

class ProtectedPkcs11Signer:
    def __init__(self,*,session_factory,api,public_key_der,key_id,verify_provenance):
        self.session_factory=session_factory
        self.api=api
        self.public_key=serialization.load_der_public_key(public_key_der)
        if not isinstance(self.public_key,ec.EllipticCurvePublicKey) or self.public_key.curve.name not in ORDERS:
            raise CustodyDenied('UNSUPPORTED_HSM_CURVE')
        self.fingerprint=hashlib.sha256(public_key_der).hexdigest()
        if not isinstance(key_id,(bytes,bytearray)) or not 1<=len(key_id)<=64:raise CustodyDenied('HSM_ENROLLMENT_REQUIRED')
        self.key_id=bytes(key_id)
        if not self.key_id or len(self.key_id)>64 or not callable(verify_provenance):
            raise CustodyDenied('HSM_ENROLLMENT_REQUIRED')
        self.verify_provenance=verify_provenance

    def sign(self,message_digest,authorization):
        require_accepted_treasury_jit_signing()
        # authorization is an opaque committed root-operation reference. The
        # provenance checker independently validates account/key/operation scope AND
        # the exact supplied digest. A valid commit cannot authorize another hash.
        if not isinstance(message_digest,bytes) or len(message_digest)!=32:
            raise CustodyDenied('INVALID_SIGNING_DIGEST')
        try:
            if self.verify_provenance(self.fingerprint,authorization,message_digest) is not True:
                raise CustodyDenied('HSM_AUTHORIZATION_REQUIRED')
            a=self.api.Attribute
            with self.session_factory() as session:
                keys=list(session.get_objects({a.CLASS:self.api.ObjectClass.PRIVATE_KEY,a.ID:self.key_id,a.KEY_TYPE:self.api.KeyType.EC}))
                if len(keys)!=1:
                    raise CustodyDenied('HSM_KEY_NOT_UNIQUE')
                key=keys[0]
                required={a.SENSITIVE:True,a.ALWAYS_SENSITIVE:True,a.EXTRACTABLE:False,a.NEVER_EXTRACTABLE:True,a.LOCAL:True,a.TOKEN:True,a.SIGN:True,a.DERIVE:False,a.DECRYPT:False,a.UNWRAP:False}
                if any(key[k] is not expected for k,expected in required.items()):
                    raise CustodyDenied('HSM_KEY_POLICY_REJECTED')
                # CKM_ECDSA signs the supplied digest WITHOUT hashing again.
                raw=bytes(key.sign(message_digest,mechanism=self.api.Mechanism.ECDSA))
            if len(raw)!=64:
                raise CustodyDenied('INVALID_HSM_SIGNATURE')
            n=ORDERS[self.public_key.curve.name]
            r,s=int.from_bytes(raw[:32],'big'),int.from_bytes(raw[32:],'big')
            if not 0<r<n or not 0<s<n:
                raise CustodyDenied('INVALID_HSM_SIGNATURE')
            self.public_key.verify(utils.encode_dss_signature(r,s),message_digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            # Curve-order normalization, verified before and after normalization.
            s=min(s,n-s)
            self.public_key.verify(utils.encode_dss_signature(r,s),message_digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            if self.verify_provenance(self.fingerprint,authorization,message_digest) is not True:
                raise CustodyDenied('HSM_AUTHORIZATION_REQUIRED')
            return r.to_bytes(32,'big')+s.to_bytes(32,'big')
        except Exception as error:
            # Even a dependency-raised CustodyDenied is untrusted diagnostic text.
            # Preserve only fixed local codes; never forward the original error.
            code='HSM_SIGNING_UNCERTAIN'
            allowed={'HSM_AUTHORIZATION_REQUIRED','HSM_KEY_NOT_UNIQUE','HSM_KEY_POLICY_REJECTED','INVALID_HSM_SIGNATURE'}
            if type(error) is CustodyDenied and len(error.args)==1 and type(error.args[0]) is str and error.args[0] in allowed:
                code=error.args[0]
            raise CustodyDenied(code) from None

def open_pkcs11_session_factory(*,module_path,module_sha256,token_serial,pin_provider):
    # Called only from a measured immutable deployment; directory ownership and
    # transitive shared-library integrity belong to image verification, not this hash alone.
    module=Path(module_path)
    if not module.is_absolute() or module.resolve()!=module or not module.is_file() or hashlib.sha256(module.read_bytes()).hexdigest()!=module_sha256:
        raise CustodyDenied('UNVERIFIED_PKCS11_MODULE')
    try:
        import pkcs11
        lib=pkcs11.lib(str(module))
        tokens=list(lib.get_tokens(token_serial=token_serial))
        if len(tokens)!=1:
            raise CustodyDenied('HSM_TOKEN_NOT_UNIQUE')
        token=tokens[0]
        # Vendor hardware attestation and token identity must additionally be
        # established by the independent verify_provenance dependency above.
        return pkcs11,lambda:token.open(user_pin=pin_provider())
    except CustodyDenied:
        raise
    except Exception:
        raise CustodyDenied('HSM_NOT_CONFIGURED') from None
