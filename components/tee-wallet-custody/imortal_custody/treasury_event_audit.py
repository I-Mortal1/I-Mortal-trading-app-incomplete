"""I_Mortal bounded PUBLIC audit index codec, not verified execution evidence.

Only an admitted TEE may construct authoritative records from independently
verified receipts. This parser checks representation/consistency, not receipt
authenticity, measured execution, encryption, durability, completeness or trust.
Never persist its output as plaintext private audit storage or expose to agents.
"""
from dataclasses import dataclass
import hashlib
import json
import re
from .common import CustodyDenied, canonical, strict_json
from .treasury_event_intent import parse_public_pre_key_event
from .treasury_jit_intent import parse_public_signing_intent

_DIGESTS=('event_id','pre_key_request_digest','account_digest','device_identity_digest','key_fingerprint',
 'key_version_digest','operation_digest','policy_digest','runtime_digest',
 'dependencies_digest','admission_receipt_digest','key_creation_receipt_digest',
 'reservation_receipt_digest','checkpoint_digest')
_OPTIONAL=('jit_intent_digest','signer_receipt_digest','signature_digest',
 'outcome_receipt_digest','disable_receipt_digest','destruction_receipt_digest')
_FIELDS=frozenset((*_DIGESTS,*_OPTIONAL,'protocol','sequence','previous_record_digest',
 'created_at','expires_at','recorded_at','signed_at','signing_uses','status','destruction_status'))

def _deny():raise CustodyDenied('TREASURY_EVENT_AUDIT_INDEX_INVALID') from None
def _digest(value):
    return type(value)is str and re.fullmatch(r'[0-9a-f]{64}',value)is not None and value!='0'*64

@dataclass(frozen=True,slots=True,repr=False)
class PublicEventAuditIndex:
    canonical: bytes
    def __repr__(self):return '<I_Mortal public audit index; unverified>'
    def digest(self):return hashlib.sha256(b'I-MORTAL:EVENT-AUDIT-INDEX:V1\x00'+self.canonical).hexdigest()

def parse_public_event_audit_index(raw):
    """No clock, provider, file, authority or key port; no acceptance result."""
    try:
        if type(raw)is not bytes or not 1<=len(raw)<=8192:_deny()
        value=strict_json(raw.decode('ascii'))
        if type(value)is not dict or set(value)!=_FIELDS or canonical(value)!=raw:_deny()
        if type(value['protocol'])is not str or value['protocol']!='imortal-event-audit-index-v1':_deny()
        if any(not _digest(value[n]) for n in _DIGESTS):_deny()
        if any(value[n]is not None and not _digest(value[n]) for n in _OPTIONAL):_deny()
        for name in ('sequence','created_at','expires_at','recorded_at'):
            if type(value[name])is not int or not 0<=value[name]<2**63:_deny()
        if value['sequence']<1:_deny()
        if value['sequence']==1:
            if value['previous_record_digest']is not None:_deny()
        elif not _digest(value['previous_record_digest']):_deny()
        if not 0<value['expires_at']-value['created_at']<=60 or value['recorded_at']<value['created_at']:_deny()
        uses=value['signing_uses'];signed=value['signed_at']
        if uses is not None and (type(uses)is not int or uses not in (0,1)):_deny()
        if type(value['status'])is not str or value['status'] not in ('signed','unused','denied','expired','canceled','failed','uncertain'):_deny()
        if uses==1:
            if (type(signed)is not int or not value['created_at']<=signed<value['expires_at']
                    or signed>value['recorded_at'] or any(value[n]is None for n in
                    ('jit_intent_digest','signer_receipt_digest','signature_digest'))):_deny()
        elif signed is not None or value['signer_receipt_digest']is not None or value['signature_digest']is not None:_deny()
        if value['status']=='signed' and uses!=1:_deny()
        if value['status'] in ('unused','denied','expired') and uses!=0:_deny()
        if value['status']=='expired' and value['recorded_at']<value['expires_at']:_deny()
        if uses is None and value['status']!='uncertain':_deny()
        state=value['destruction_status']
        if type(state)is not str or state not in ('pending','destroyed','uncertain'):_deny()
        if (state=='destroyed') != (value['destruction_receipt_digest']is not None):_deny()
        if state=='destroyed' and value['disable_receipt_digest']is None:_deny()
        return PublicEventAuditIndex(raw)
    except Exception:_deny()

def check_public_event_audit_successor(previous_raw, current_raw):
    """Consistency only; inputs/checkpoints/receipts still need native trust.

    A terminal key cannot execute again. Later entries reconcile historical
    effects or append disable/destruction proof; they do not renew authority.
    """
    try:
        previous=parse_public_event_audit_index(previous_raw)
        current=parse_public_event_audit_index(current_raw)
        before=json.loads(previous.canonical);after=json.loads(current.canonical)
        if (after['sequence']!=before['sequence']+1
                or after['previous_record_digest']!=previous.digest()
                or after['recorded_at']<before['recorded_at']):_deny()
        # Event/key, admission, reservation and measured operation cannot change.
        stable=tuple(n for n in _DIGESTS if n!='checkpoint_digest')+('created_at','expires_at')
        if any(after[n]!=before[n] for n in stable):_deny()
        for name in ('jit_intent_digest','signer_receipt_digest','signature_digest',
                     'disable_receipt_digest','destruction_receipt_digest','signed_at'):
            if before[name]is not None and after[name]!=before[name]:_deny()
        if before['outcome_receipt_digest']is not None and after['outcome_receipt_digest']is None:_deny()
        if before['signing_uses']is not None and after['signing_uses']!=before['signing_uses']:_deny()
        if before['destruction_status']=='destroyed' and after['destruction_status']!='destroyed':_deny()
        if before['status'] in ('unused','denied','expired','canceled','failed') and before['signing_uses']==0:
            if after['status']!=before['status']:_deny()
        # Resolving an unknown outcome may reveal an earlier use, never a new one.
        if before['signing_uses']is None and after['signing_uses']==1:
            if after['signed_at']>before['recorded_at']:_deny()
    except Exception:_deny()

def check_public_event_audit_binding(event_raw, audit_raw, *, final_intent_raw=None):
    """Public cross-record consistency ONLY; never native approval or proof.

    Parse historical timestamps at creation/issuance, not wall-clock now. Native
    admission must separately verify current time, revocation, receipts, key
    provenance and independent checkpoints before any actual effect.
    """
    try:
        audit=json.loads(parse_public_event_audit_index(audit_raw).canonical)
        event=parse_public_pre_key_event(event_raw,now=audit['created_at'])
        requested=json.loads(event.canonical)
        account=hashlib.sha256(b'I-MORTAL:AUDIT-ACCOUNT:V1\x00'+canonical({
            'tenant':requested['tenant'],'account':requested['account']})).hexdigest()
        if (audit['event_id']!=requested['event_id'] or audit['pre_key_request_digest']!=event.digest()
                or audit['account_digest']!=account
                or audit['device_identity_digest']!=requested['original_device_identity_digest']
                or audit['operation_digest']!=requested['exact_operation_digest']
                or audit['expires_at']>requested['expiry']):_deny()
        if final_intent_raw is None:
            if audit['jit_intent_digest']is not None or audit['signing_uses']==1:_deny()
            return
        if type(final_intent_raw)is not bytes or not 1<=len(final_intent_raw)<=4096:_deny()
        candidate=strict_json(final_intent_raw.decode('ascii'))
        if type(candidate)is not dict or type(candidate.get('issued_at'))is not int:_deny()
        final=parse_public_signing_intent(final_intent_raw,now=candidate['issued_at'])
        signed=json.loads(final.canonical)
        common=('tenant','account','device','session','provider','network','audience',
                'role','authority_epoch','exact_operation_digest','consent','nonce')
        if (any(signed[n]!=requested[n] for n in common)
                or signed['immutable_key_version']!=audit['key_version_digest']
                or audit['jit_intent_digest']!=final.digest()
                or not audit['created_at']<=signed['issued_at']<signed['expiry']<=audit['expires_at']
                or signed['issued_at']>audit['recorded_at']):_deny()
        if audit['signing_uses']==1 and not signed['issued_at']<=audit['signed_at']<signed['expiry']:_deny()
    except Exception:_deny()
