"""I_Mortal Google KMS HSM adapter. No key creation, export, retries or fallback.

Transport and provenance authorization are deployment-owned, never browser inputs.
IAM access alone does not establish attested workload or committed root authority.
"""
import base64
import hashlib
import re
import threading
import time
import urllib.request
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from .common import CustodyDenied, canonical, strict_json, snapshot_public_json
from .signer import ORDERS
from .treasury_jit import require_accepted_treasury_jit_signing

from .kms_resource import VERSION
from .I_Mortal_public_signature_profile import P256SignatureProfile,ROLES
ALGORITHMS = {'EC_SIGN_P256_SHA256': 'secp256r1', 'EC_SIGN_SECP256K1_SHA256': 'secp256k1'}

def crc32c(data):
    value = 0xffffffff
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0x82f63b78 if value & 1 else 0)
    return value ^ 0xffffffff

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise CustodyDenied('GOOGLE_HSM_REDIRECT_DENIED')

def _request_body(operation, body):
    """Closed wire schema; no key-import, seed, arbitrary metadata or extra fields.

    A byte-length check cannot distinguish a random DEK from a wallet seed.
    The isolated caller and independently approved custody profile must enforce
    that semantic boundary. Wrapping intentionally discloses the DEK to KMS.
    """
    if type(operation) is not str or operation not in ('metadata','sign','wrap','unwrap'):raise ValueError()
    body=snapshot_public_json(body)
    if operation=='metadata':
        if body is not None: raise ValueError()
        return None
    if type(body) is not dict or any(type(k) is not str for k in body):raise ValueError()
    if operation=='sign':
        if set(body)!={'digest','digestCrc32c'} or type(body['digest']) is not dict or any(type(k) is not str for k in body['digest']) or set(body['digest'])!={'sha256'}:raise ValueError()
        fields=[(body['digest']['sha256'],body['digestCrc32c'],32,32)]
    else:
        field='plaintext' if operation=='wrap' else 'ciphertext'
        if set(body)!={field,field+'Crc32c','additionalAuthenticatedData','additionalAuthenticatedDataCrc32c'}:raise ValueError()
        fields=[(body[field],body[field+'Crc32c'],32,32 if operation=='wrap' else 4096),
                (body['additionalAuthenticatedData'],body['additionalAuthenticatedDataCrc32c'],1,4096)]
    for encoded,checksum,minimum,maximum in fields:
        if type(encoded) is not str or len(encoded)>8192:raise ValueError()
        raw=base64.b64decode(encoded,validate=True)
        if not minimum<=len(raw)<=maximum or base64.b64encode(raw).decode()!=encoded or type(checksum) is not str or checksum!=str(crc32c(raw)):raise ValueError()
    return canonical(body)

class GoogleKmsRestTransport:
    """Fixed Google endpoint; short-lived credential callback; bounded response.

    Credential provider must be independently restricted to approved workloads.
    No metadata token discovery, service-account JSON file, or CLI subprocess.
    """
    __slots__=('_slots','allowed_operations','tokens','opener')
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_GOOGLE_HSM_TRANSPORT_CONFIGURATION')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_GOOGLE_HSM_TRANSPORT_CONFIGURATION')
    def __init__(self, *, access_token_provider, allowed_operations=frozenset({'metadata','sign'}), maximum_inflight=8):
        if any(hasattr(self,name) for name in GoogleKmsRestTransport.__slots__):
            raise CustodyDenied('IMMUTABLE_GOOGLE_HSM_TRANSPORT_CONFIGURATION')
        if type(maximum_inflight) is not int or not 1<=maximum_inflight<=32:
            raise CustodyDenied('GOOGLE_HSM_CAPACITY_POLICY_REQUIRED')
        if not callable(access_token_provider): raise CustodyDenied('WORKLOAD_CREDENTIAL_REQUIRED')
        if type(allowed_operations) not in (set,frozenset) or any(type(v) is not str for v in allowed_operations):
            raise CustodyDenied('SEPARATE_SIGNING_AND_STORAGE_TRANSPORTS_REQUIRED')
        allowed=frozenset(allowed_operations)
        if allowed not in (frozenset({'metadata','sign'}),frozenset({'metadata','wrap','unwrap'})):
            raise CustodyDenied('SEPARATE_SIGNING_AND_STORAGE_TRANSPORTS_REQUIRED')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        object.__setattr__(self,'_slots',threading.BoundedSemaphore(maximum_inflight))
        object.__setattr__(self,'allowed_operations',allowed)
        object.__setattr__(self,'tokens',access_token_provider);object.__setattr__(self,'opener',opener)
    def exchange(self, version, operation, body=None):
        if type(operation) is not str:
            raise CustodyDenied('GOOGLE_HSM_TRANSPORT_DENIED_OR_UNCERTAIN')
        if operation == 'sign':
            require_accepted_treasury_jit_signing()
        admitted=False
        try:
            started=time.monotonic_ns();last=started
            if type(started) is not int or started<0:raise ValueError()
            slots=self._slots;tokens=self.tokens;opener=self.opener;allowed=self.allowed_operations
            open_request=opener.open
            def references_current():
                if self._slots is not slots or self.tokens is not tokens or self.opener is not opener or self.allowed_operations is not allowed:raise ValueError()
            def remaining():
                nonlocal last
                references_current();now=time.monotonic_ns()
                if type(now) is not int or not last<=now<started+20_000_000_000:raise ValueError()
                last=now;return (started+20_000_000_000-now)/1_000_000_000
            if type(version) is not str or not VERSION.fullmatch(version) or operation not in allowed: raise ValueError()
            payload=_request_body(operation,body)
            remaining()
            # Never queue credentials, JIT instructions or requests behind slow
            # providers. Capacity is local to this admitted transport instance;
            # distributed account fairness still requires native scheduler proof.
            if not slots.acquire(blocking=False):
                raise CustodyDenied('GOOGLE_HSM_CAPACITY_UNAVAILABLE')
            admitted=True
            token = tokens();remaining()
            if type(token) is not str or not re.fullmatch(r'[A-Za-z0-9._~+/-]{16,8192}={0,2}', token): raise ValueError()
            resource=version.rsplit('/cryptoKeyVersions/',1)[0] if operation=='unwrap' else version
            suffix={'metadata':'','sign':':asymmetricSign','wrap':':encrypt','unwrap':':decrypt'}[operation]
            url = 'https://cloudkms.googleapis.com/v1/' + resource + suffix
            request = urllib.request.Request(url, data=payload,
                headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'},
                method='POST' if operation != 'metadata' else 'GET')
            with open_request(request, timeout=min(10,remaining())) as response:
                remaining()
                raw = response.read(65537)
                remaining();status=response.status;remaining()
                if type(status) is not int or status != 200 or type(raw) is not bytes or len(raw) > 65536: raise ValueError()
            remaining()
            result = strict_json(raw)
            if type(result) is not dict: raise ValueError()
            remaining()
            return result
        except Exception: raise CustodyDenied('GOOGLE_HSM_TRANSPORT_DENIED_OR_UNCERTAIN') from None
        finally:
            if admitted:slots.release()

class GoogleHsmDigestSigner:
    """Compatible with the custody digest signer interface (raw low-S r||s)."""
    __slots__=('transport','version','algorithm','public_key','fingerprint','verify_provenance')
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_GOOGLE_HSM_SIGNER_CONFIGURATION')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_GOOGLE_HSM_SIGNER_CONFIGURATION')
    def __init__(self, *, transport, version, algorithm, public_key_der, verify_provenance):
        if any(hasattr(self,name) for name in GoogleHsmDigestSigner.__slots__):
            raise CustodyDenied('IMMUTABLE_GOOGLE_HSM_SIGNER_CONFIGURATION')
        try:
            if (type(version) is not str or type(algorithm) is not str or type(public_key_der) is not bytes or
                    not 1<=len(public_key_der)<=4096 or not VERSION.fullmatch(version) or
                    algorithm not in ALGORITHMS or not callable(verify_provenance)):raise ValueError()
            key = serialization.load_der_public_key(public_key_der)
            if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != ALGORITHMS[algorithm]: raise ValueError()
            if key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != public_key_der: raise ValueError()
            object.__setattr__(self,'transport',transport);object.__setattr__(self,'version',version)
            object.__setattr__(self,'algorithm',algorithm);object.__setattr__(self,'public_key',key)
            object.__setattr__(self,'fingerprint',hashlib.sha256(public_key_der).hexdigest())
            object.__setattr__(self,'verify_provenance',verify_provenance)
        except Exception: raise CustodyDenied('GOOGLE_HSM_ENROLLMENT_REQUIRED') from None
    def sign(self, message_digest, authorization):
        require_accepted_treasury_jit_signing()
        try:
            if not isinstance(message_digest, bytes) or len(message_digest) != 32: raise ValueError()
            # Independent verifier must bind version/algorithm/fingerprint in its
            # enrollment and the exact digest, tenant, role, grant and workload.
            if self.verify_provenance(self.fingerprint, authorization, message_digest) is not True: raise ValueError()
            metadata = self.transport.exchange(self.version, 'metadata')
            if metadata.get('name') != self.version or metadata.get('state') != 'ENABLED' or metadata.get('protectionLevel') != 'HSM' or metadata.get('algorithm') != self.algorithm or metadata.get('importJob') or metadata.get('importTime'): raise ValueError()
            # Metadata access can block. Revocation during that call must stop
            # before asking the HSM to perform a private-key operation.
            if self.verify_provenance(self.fingerprint, authorization, message_digest) is not True: raise ValueError()
            response = self.transport.exchange(self.version, 'sign', {'digest': {'sha256': base64.b64encode(message_digest).decode('ascii')}, 'digestCrc32c': str(crc32c(message_digest))})
            if response.get('name') != self.version or response.get('protectionLevel') != 'HSM' or response.get('verifiedDigestCrc32c') is not True: raise ValueError()
            encoded=response.get('signature')
            if type(encoded) is not str or len(encoded)>144: raise ValueError()
            signature=base64.b64decode(encoded, validate=True)
            checksum=response.get('signatureCrc32c')
            if not isinstance(checksum,str) or checksum != str(crc32c(signature)): raise ValueError()
            r,s=utils.decode_dss_signature(signature); order=ORDERS[self.public_key.curve.name]
            if not 0<r<order or not 0<s<order: raise ValueError()
            self.public_key.verify(signature, message_digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            s=min(s,order-s)
            raw=r.to_bytes(32,'big')+s.to_bytes(32,'big')
            self.public_key.verify(utils.encode_dss_signature(r,s),message_digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            if self.verify_provenance(self.fingerprint, authorization, message_digest) is not True: raise ValueError()
            return raw
        except Exception: raise CustodyDenied('GOOGLE_HSM_SIGNING_DENIED_OR_UNCERTAIN') from None

class GoogleHsmRootReceiptSigner:
    __slots__=('signer','profile','verify_commit')
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_GOOGLE_ROOT_SIGNER_CONFIGURATION')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_GOOGLE_ROOT_SIGNER_CONFIGURATION')
    def __init__(self, *, signer, profile, verify_commit):
        if any(hasattr(self,name) for name in GoogleHsmRootReceiptSigner.__slots__):
            raise CustodyDenied('IMMUTABLE_GOOGLE_ROOT_SIGNER_CONFIGURATION')
        if type(profile) is not P256SignatureProfile or profile.role!='root-receipt' or signer.algorithm!='EC_SIGN_P256_SHA256' or signer.version!=profile.version or signer.fingerprint!=profile.fingerprint or not callable(verify_commit):
            raise CustodyDenied('GOOGLE_ROOT_SIGNER_ENROLLMENT_REQUIRED')
        object.__setattr__(self,'signer',signer);object.__setattr__(self,'profile',profile)
        object.__setattr__(self,'verify_commit',verify_commit)
    def sign_receipt(self, message, authorization):
        require_accepted_treasury_jit_signing()
        from .root_signer import ProtectedRootReceiptSigner
        try:
            # Same strict operation/custody schema; no generic wallet signing.
            ProtectedRootReceiptSigner._payload(self,message)
            fingerprint=hashlib.sha256(message).hexdigest()
            if self.verify_commit(self.profile.fingerprint,fingerprint,authorization) is not True: raise ValueError()
            signature=self.signer.sign(hashlib.sha256(self.profile.message(message)).digest(),authorization)
            self.profile.verify(signature,message)
            if self.verify_commit(self.profile.fingerprint,fingerprint,authorization) is not True: raise ValueError()
            return signature
        except Exception: raise CustodyDenied('ROOT_RECEIPT_SIGNING_DENIED_OR_UNCERTAIN') from None

class GoogleHsmScopedMessageSigner:
    """Release/checkpoint authority adapter; commit authorization is mandatory.

    Resolving authorization must authenticate the durable checkpoint mutation or
    approved release, freshness and exact message. Not a public signing service.
    """
    __slots__=('signer','profile','resolve')
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_GOOGLE_SCOPED_SIGNER_CONFIGURATION')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_GOOGLE_SCOPED_SIGNER_CONFIGURATION')
    def __init__(self, *, signer, profile, resolve_authorization):
        if any(hasattr(self,name) for name in GoogleHsmScopedMessageSigner.__slots__):
            raise CustodyDenied('IMMUTABLE_GOOGLE_SCOPED_SIGNER_CONFIGURATION')
        if type(profile) is not P256SignatureProfile or profile.role not in ('checkpoint','release') or signer.algorithm!='EC_SIGN_P256_SHA256' or signer.version!=profile.version or signer.fingerprint!=profile.fingerprint or not callable(resolve_authorization):
            raise CustodyDenied('GOOGLE_SCOPED_SIGNER_ENROLLMENT_REQUIRED')
        object.__setattr__(self,'signer',signer);object.__setattr__(self,'profile',profile)
        object.__setattr__(self,'resolve',resolve_authorization)
    def sign(self,message):
        require_accepted_treasury_jit_signing()
        try:
            payload=strict_json(message)
            expected='imortal-checkpoint-receipt-v1' if self.profile.role=='checkpoint' else 'imortal-release-v1'
            if not isinstance(payload,dict) or payload.get('protocol')!=expected or canonical(payload)!=message: raise ValueError()
            authorization=self.resolve(self.profile.role,hashlib.sha256(message).hexdigest())
            if authorization is None: raise ValueError()
            signature=self.signer.sign(hashlib.sha256(self.profile.message(message)).digest(),authorization)
            self.profile.verify(signature,message)
            return signature
        except Exception: raise CustodyDenied('GOOGLE_SCOPED_SIGNING_DENIED_OR_UNCERTAIN') from None
