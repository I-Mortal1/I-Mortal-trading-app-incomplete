"""Sign-only Ed25519 root-receipt HSM adapter, with no software fallback.

Not a wallet signer and not a root authority. The independent commit verifier
must authenticate the original durable root commit AND exact receipt digest,
current policy/enrollment, root-key role and attested caller before/after use.
Vendor PKCS#11 EdDSA support/provenance still requires physical acceptance.
"""
import hashlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .common import CustodyDenied,canonical,strict_json,hex_digest
from .treasury_jit import require_accepted_treasury_jit_signing

class ProtectedRootReceiptSigner:
    def __init__(self,*,session_factory,api,public_key_der,key_id,verify_commit):
        self.sessions=session_factory;self.api=api;self.key=serialization.load_der_public_key(public_key_der)
        if not isinstance(self.key,Ed25519PublicKey) or not callable(verify_commit) or not callable(session_factory):raise CustodyDenied('PROTECTED_ROOT_RECEIPT_KEY_REQUIRED')
        if not isinstance(key_id,(bytes,bytearray)) or not 1<=len(key_id)<=64:raise CustodyDenied('ROOT_KEY_ENROLLMENT_REQUIRED')
        self.fingerprint=hashlib.sha256(public_key_der).hexdigest();self.id=bytes(key_id);self.verify_commit=verify_commit
        if not 1<=len(self.id)<=64:raise CustodyDenied('ROOT_KEY_ENROLLMENT_REQUIRED')
    def _payload(self,message):
        if not isinstance(message,bytes) or not 1<=len(message)<=16384:raise ValueError()
        p=strict_json(message)
        common={'protocol','request_id','request_digest','nonce','policy_digest','committed_at','expires_at','grant_revision'}
        extra={'workload_digest','policy_revision'} if p.get('protocol')=='imortal-root-operation-commit-v1' else {'signer_fingerprint'} if p.get('protocol')=='imortal-root-custody-commit-v1' else None
        if extra is None or set(p)!=common|extra or canonical(p)!=message:raise ValueError()
        for k in ('request_id','request_digest','nonce','policy_digest',*({'workload_digest'} if 'workload_digest'in p else {'signer_fingerprint'})):hex_digest(p[k])
        for k in ('committed_at','expires_at','grant_revision',*({'policy_revision'} if 'policy_revision'in p else set())):
            if type(p[k])is not int:raise ValueError()
        if p['committed_at']<0 or not p['committed_at']<p['expires_at']<=p['committed_at']+120 or p['grant_revision']<1 or p.get('policy_revision',1)<1:raise ValueError()
    def sign_receipt(self,message,authorization):
        require_accepted_treasury_jit_signing()
        try:
            self._payload(message);fingerprint=hashlib.sha256(message).hexdigest()
            if self.verify_commit(self.fingerprint,fingerprint,authorization)is not True:raise ValueError()
            a=self.api.Attribute
            with self.sessions() as session:
                keys=list(session.get_objects({a.CLASS:self.api.ObjectClass.PRIVATE_KEY,a.ID:self.id,a.KEY_TYPE:self.api.KeyType.EC_EDWARDS}))
                if len(keys)!=1:raise ValueError()
                key=keys[0]
                expected={a.SENSITIVE:True,a.ALWAYS_SENSITIVE:True,a.EXTRACTABLE:False,a.NEVER_EXTRACTABLE:True,a.LOCAL:True,a.TOKEN:True,a.SIGN:True,a.DERIVE:False,a.DECRYPT:False,a.UNWRAP:False}
                if any(key[k]is not value for k,value in expected.items()):raise ValueError()
                # Pure Ed25519 signs the canonical MESSAGE; do not prehash it.
                signature=bytes(key.sign(message,mechanism=self.api.Mechanism.EDDSA))
            if len(signature)!=64:raise ValueError()
            self.key.verify(signature,message)
            if self.verify_commit(self.fingerprint,fingerprint,authorization)is not True:raise ValueError()
            return signature
        except Exception:raise CustodyDenied('ROOT_RECEIPT_SIGNING_DENIED_OR_UNCERTAIN') from None
