"""I_Mortal public quota commit/fence consistency checks; NEVER authority.

Native admitted TEE must independently authenticate these facts, verify AEAD,
actual committed storage and current external checkpoint/fence, consume the
challenge and recheck authorization at mail use. This module does none of that.
It returns no delivery permission, credential, handle or signature capability.
"""
import re
from imortal_custody.common import CustodyDenied,canonical,strict_json,snapshot_public_json

REFS=('account_ref','registration_ref','challenge_ref','request_digest','policy_ref',
      'store_ref','store_epoch','writer_ref','writer_epoch','checkpoint_digest',
      'peer_binding_digest','handoff_challenge')

def check_public_quota_receipt(wire,*,expected,minimum_sequence,now):
    """Success None means public consistency only; expected is independently resolved.

    Never populate expected/minimum_sequence from the receipt being checked,
    restored database, agent, UI or caller-supplied policy. No fallback allowed.
    """
    try:
        expected=snapshot_public_json(expected)
        if type(expected)is not dict or set(expected)!=set(REFS):raise ValueError()
        for value in expected.values():
            if type(value)is not str or re.fullmatch('[0-9a-f]{64}',value)is None or value=='0'*64:raise ValueError()
        if (type(minimum_sequence)is not int or not 1<=minimum_sequence<2**63
            or type(now)is not int or not 0<=now<2**63
            or type(wire)is not bytes or not 1<=len(wire)<=4096):raise ValueError()
        receipt=strict_json(wire.decode('ascii'))
        bound=dict(protocol='imortal-recovery-mail-quota-commit-v1',**expected)
        fields=set(bound)|{'committed','affected','sequence','observed_at','issued_at','expires_at'}
        if type(receipt)is not dict or set(receipt)!=fields or canonical(receipt)!=wire:raise ValueError()
        if any(type(receipt[k])is not str or receipt[k]!=v for k,v in bound.items()):raise ValueError()
        if receipt['committed']is not True or type(receipt['affected'])is not int or receipt['affected']!=1:raise ValueError()
        for key in ('sequence','observed_at','issued_at','expires_at'):
            if type(receipt[key])is not int or not 0<=receipt[key]<2**63:raise ValueError()
        if (receipt['sequence']<minimum_sequence
            or not receipt['observed_at']<=receipt['issued_at']<=now<receipt['expires_at']
            or not 0<receipt['expires_at']-receipt['issued_at']<=15
            or now-receipt['observed_at']>15):raise ValueError()
    except Exception:raise CustodyDenied('RECOVERY_QUOTA_COMMIT_FENCE_BINDING_REQUIRED') from None
