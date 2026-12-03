"""I_Mortal PUBLIC generation-claim receipt shape/binding; never authority.

Admitted native TEE must independently authenticate peer/store/checkpoint,
reserve/consume the handoff challenge, verify actual committed durable claim
and current policy/revocation at provider use. This codec implements NONE of
those services and returns no handle, authorization Boolean or generation port.
"""
import hashlib,json,re
from .common import CustodyDenied,canonical,strict_json
from .treasury_event_intent import parse_public_pre_key_event

def _deny():raise CustodyDenied('TREASURY_GENERATION_CLAIM_BINDING_REQUIRED') from None
def _digest(value):
    return type(value)is str and re.fullmatch(r'[a-f0-9]{64}',value)is not None and value!='0'*64

def check_public_generation_claim(wire,*,event_raw,expected_attempt_ref,expected_store_ref,
        expected_store_epoch,expected_peer_binding_digest,expected_challenge,
        expected_checkpoint_digest,minimum_sequence,now):
    """Expected facts must come from independent enrollment, never wire echoes.

    Success is None and means consistent public representation ONLY. No signature,
    hardware provenance, database commit, freshness of the supplied clock,
    checkpoint authenticity or durable single-use consumption is established.
    """
    try:
        if type(wire)is not bytes or not 1<=len(wire)<=4096:_deny()
        expected=(expected_attempt_ref,expected_store_ref,expected_store_epoch,
                  expected_peer_binding_digest,expected_challenge,expected_checkpoint_digest)
        if any(not _digest(v)for v in expected):_deny()
        if type(minimum_sequence)is not int or not 1<=minimum_sequence<2**63:_deny()
        event=parse_public_pre_key_event(event_raw,now=now);v=json.loads(event.canonical)
        account=hashlib.sha256(b'I-MORTAL:AUDIT-ACCOUNT:V1\x00'+canonical({
            'tenant':v['tenant'],'account':v['account']})).hexdigest()
        event_ref=hashlib.sha256(b'I-MORTAL:PRE-KEY-EVENT-ID:V1\x00'+canonical({
            'tenant':v['tenant'],'account':v['account'],'event_id':v['event_id']})).hexdigest()
        receipt=strict_json(wire.decode('ascii'))
        bound=dict(protocol='imortal-pre-key-generation-claim-v1',account_ref=account,event_ref=event_ref,
          event_digest=event.digest(),attempt_ref=expected_attempt_ref,store_ref=expected_store_ref,
          store_epoch=expected_store_epoch,peer_binding_digest=expected_peer_binding_digest,
          challenge=expected_challenge,checkpoint_digest=expected_checkpoint_digest)
        fields=set(bound)|{'committed','affected','sequence','observed_at','issued_at','expires_at'}
        if type(receipt)is not dict or set(receipt)!=fields or canonical(receipt)!=wire:_deny()
        if any(type(receipt[n])is not str or receipt[n]!=item for n,item in bound.items()):_deny()
        if receipt['committed']is not True or type(receipt['affected'])is not int or receipt['affected']!=1:_deny()
        for n in ('sequence','observed_at','issued_at','expires_at'):
            if type(receipt[n])is not int or not 0<=receipt[n]<2**63:_deny()
        if (receipt['sequence']<minimum_sequence
            or not v['issued_at']<=receipt['observed_at']<=receipt['issued_at']<=now<receipt['expires_at']<=v['expiry']
            or not 0<receipt['expires_at']-receipt['issued_at']<=15
            or now-receipt['observed_at']>15):_deny()
    except Exception:_deny()
