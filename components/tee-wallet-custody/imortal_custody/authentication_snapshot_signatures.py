"""I_Mortal public registry/trust signature verification; NOT login authority.

Pins and the outstanding request must come from accepted host composition.
No nonce consumption, current registry commitment, hardware provenance or JIT
authorization follows from cryptographically valid caller-selected public keys.
"""
from dataclasses import dataclass
import hashlib,json,math,re,time
from types import MappingProxyType
from typing import Mapping
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from .authentication_binding_review import review_authentication_binding,UnverifiedAuthenticationBindingReview
from .authentication_enrollment_candidate import _PREFIX
from .common import CustodyDenied

_ORDER=int('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',16)
_REQUEST=('audience','authority_epoch','candidate_digest','minimum_revision','nonce','platform','protocol','trust_epoch')
_ENVELOPE=('expires_at','issued_at','protocol','registry_signature','request_digest','snapshot_digest','trust_signature')
_SIGNED=('expires_at','issued_at','protocol','request_digest','snapshot_digest')

def _canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def _digest(value):return hashlib.sha256(value).hexdigest()
def _parse(raw,fields):
    value=json.loads(raw.decode('utf-8','strict'))
    if (type(value) is not dict or set(value)!=set(fields)
        or any(type(value[k]) is not str for k in fields) or _canonical(value)!=raw):raise ValueError()
    return value
def _positive(value):
    if re.fullmatch(r'[1-9][0-9]{0,15}',value) is None or int(value)>9007199254740991:raise ValueError()
    return int(value)
def _public(raw):
    if len(raw)!=91 or not raw.startswith(_PREFIX):raise ValueError()
    key=serialization.load_der_public_key(raw)
    if (not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1)
        or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=raw):raise ValueError()
    return key
def _signature(value):
    if re.fullmatch(r'[a-f0-9]{128}',value) is None:raise ValueError()
    r,s=int(value[:64],16),int(value[64:],16)
    if not 0<r<_ORDER or not 0<s<=_ORDER//2:raise ValueError()
    return utils.encode_dss_signature(r,s)
def _verify(key,signature,message):key.verify(signature,message,ec.ECDSA(hashes.SHA256()))

@dataclass(frozen=True,slots=True)
class SignatureCheckedAuthenticationSnapshot:
    review: UnverifiedAuthenticationBindingReview
    request: Mapping[str,str]
    expires_at: int
    kind: str='signature-checked-authentication-snapshot-not-enrollment-authority'

def check_authentication_snapshot_signatures(candidate_wire,snapshot_wire,envelope_wire,request_wire,registry_spki,trust_spki):
    try:
        started=time.monotonic();before=math.floor(time.time())
        for raw,limit in ((candidate_wire,4096),(snapshot_wire,4096),(envelope_wire,4096),(request_wire,4096),(registry_spki,91),(trust_spki,91)):
            if type(raw) is not bytes or not 1<=len(raw)<=limit:raise ValueError()
        request=_parse(request_wire,_REQUEST);envelope=_parse(envelope_wire,_ENVELOPE)
        if (request['audience']!='imortal-authentication-registry' or request['protocol']!='imortal-authentication-registry-request-v2'
            or envelope['protocol']!='imortal-authentication-registry-receipt-v2'
            or re.fullmatch(r'[a-f0-9]{64}',request['nonce']) is None or request['nonce']=='0'*64
            or request['candidate_digest']!=_digest(candidate_wire) or envelope['request_digest']!=_digest(request_wire)
            or envelope['snapshot_digest']!=_digest(snapshot_wire)):raise ValueError()
        _positive(request['authority_epoch']);_positive(request['trust_epoch']);minimum=_positive(request['minimum_revision'])
        issued,expires=_positive(envelope['issued_at']),_positive(envelope['expires_at'])
        if issued>before or before-issued>5 or expires<=before or expires-issued>15:raise ValueError()
        review=review_authentication_binding(candidate_wire,snapshot_wire)
        if (request['authority_epoch']!=review.snapshot['authority_epoch'] or request['platform']!=review.snapshot['platform']
            or minimum>_positive(review.snapshot['registry_revision']) or registry_spki==trust_spki):raise ValueError()
        fingerprints={_digest(registry_spki),_digest(trust_spki)}
        if any(review.snapshot[k] in fingerprints for k in ('original_fingerprint','authentication_fingerprint','transaction_approval_fingerprint','manual_fingerprint','agent_fingerprint')):raise ValueError()
        registry,trust=_public(registry_spki),_public(trust_spki)
        payload=_canonical({k:envelope[k] for k in _SIGNED})
        _verify(registry,_signature(envelope['registry_signature']),b'I-MORTAL:AUTHENTICATION-REGISTRY:V2\n'+payload)
        _verify(trust,_signature(envelope['trust_signature']),b'I-MORTAL:AUTHENTICATION-REGISTRY-TRUST:V2\n'+payload)
        after=math.floor(time.time());finished=time.monotonic()
        if (after<before or after-issued>5 or after>=expires or not math.isfinite(started)
            or not math.isfinite(finished) or finished<started or finished-started>=5):raise ValueError()
        return SignatureCheckedAuthenticationSnapshot(review,MappingProxyType(request),expires)
    except Exception:
        raise CustodyDenied('AUTHENTICATION_SNAPSHOT_SIGNATURES_DENIED') from None
