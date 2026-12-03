"""I_Mortal public ZK statement binding; NOT a proof verifier or authority.

Trusted TEE composition must construct expected bytes independently from the
reserved event, never echo caller claims. No witness, key/share, prover callback
or provider credential is accepted. Cryptographic/runtime acceptance is pending.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from .common import CustodyDenied, canonical
from .treasury_jit_intent import parse_public_signing_intent

_DIGESTS=('tenant_commitment','account_commitment','device_identity_digest',
          'session_commitment','event_id','operation_digest','key_fingerprint',
          'policy_commitment','consent_commitment','jit_commitment','nullifier',
          'circuit_digest','verification_key_digest')
_FIELDS=frozenset((*_DIGESTS,'protocol','network','audience','authority_epoch','issued_at','expiry'))
_DOMAIN=b'I-MORTAL:ZK-AUTHORIZATION-STATEMENT:V1\0'

def _deny():raise CustodyDenied('ZK_AUTHORIZATION_STATEMENT_INVALID') from None

@dataclass(frozen=True,slots=True,repr=False)
class PublicZkStatement:
    encoded: bytes
    def digest(self):return hashlib.sha256(_DOMAIN+self.encoded).hexdigest()
    def __repr__(self):return '<I_Mortal public ZK statement; no signing authority>'

def parse_zk_statement(raw, *, now):
    """Public shape/deadline validation only; never proof verification."""
    if type(raw)is not bytes or not 1<=len(raw)<=4096 or type(now)is not int or not 0<=now<2**63:_deny()
    def pairs(items):
        out={}
        for key,value in items:
            if key in out:_deny()
            out[key]=value
        return out
    try:value=json.loads(raw.decode('ascii'),object_pairs_hook=pairs,parse_constant=lambda _: _deny())
    except (ValueError,UnicodeError,RecursionError):_deny()
    if type(value)is not dict or set(value)!=_FIELDS:_deny()
    if value['protocol']!='imortal-zk-authorization-statement-v1':_deny()
    for field in _DIGESTS:
        v=value[field]
        if type(v)is not str or re.fullmatch('[a-f0-9]{64}',v)is None or v=='0'*64:_deny()
    for field in ('network','audience'):
        v=value[field]
        if type(v)is not str or re.fullmatch('[a-z0-9][a-z0-9._:-]{0,127}',v)is None or '..' in v:_deny()
    if any(type(value[k])is not int or not 0<=value[k]<2**63 for k in ('authority_epoch','issued_at','expiry')):_deny()
    if value['authority_epoch']==0 or not value['issued_at']<=now<value['expiry'] or not 0<value['expiry']-value['issued_at']<=60:_deny()
    if canonical(value)!=raw:_deny()
    return PublicZkStatement(raw)

def match_zk_statement(raw, expected, *, now):
    """Match independent public binding, NOT authenticity/currentness/replay."""
    actual=parse_zk_statement(raw,now=now);trusted=parse_zk_statement(expected,now=now)
    if not hmac.compare_digest(actual.encoded,trusted.encoded):_deny()
    return actual

def bind_zk_statement_to_jit(raw, expected, jit_raw, *, now):
    """Public binding consistency only; no verifier, issuance or signing.

    expected must be independently constructed inside accepted TEE admission.
    The task-key public fingerprint-to-immutable-provider-reference relationship
    still requires independent enrolled registry evidence; they are not equal.
    jit_commitment is the domain-separated PUBLIC intent digest, not a hiding
    commitment scheme and never an opaque JIT capability/handle.
    """
    statement=match_zk_statement(raw,expected,now=now)
    intent=parse_public_signing_intent(jit_raw,now=now)
    zk=json.loads(statement.encoded);jit=json.loads(intent.canonical)
    for zk_field,jit_field in (('operation_digest','exact_operation_digest'),
                              ('network','network'),('audience','audience'),
                              ('authority_epoch','authority_epoch'),
                              ('issued_at','issued_at'),('expiry','expiry')):
        if zk[zk_field]!=jit[jit_field]:_deny()
    # Commits to ALL intent fields, including role, provider, device/session,
    # exact immutable key reference, consent and nonce, not only selected fields.
    if not hmac.compare_digest(zk['jit_commitment'],intent.digest()):_deny()
    return statement

def require_accepted_zk_authorization():
    # No Boolean, public hash, callback success or syntactic proof is acceptance.
    # Implement audited verifier + pinned circuit/VK + independent current state
    # + durable nullifier consumption and threshold/onchain acceptance first.
    raise CustodyDenied('ZK_AUTHORIZATION_ACCEPTANCE_REQUIRED')
