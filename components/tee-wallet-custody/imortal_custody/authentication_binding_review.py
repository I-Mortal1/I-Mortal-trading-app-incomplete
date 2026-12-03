"""I_Mortal PUBLIC V2 record comparison; never registry trust or login authority.

Matching forged inputs remain forged. An accepted host must separately establish
signed provenance, current trust, device possession, consent and one-use JIT.
"""
from dataclasses import dataclass
import json
import re
from types import MappingProxyType
from typing import Mapping
from .authentication_enrollment_candidate import parse_authentication_enrollment_candidate
from .common import CustodyDenied

_FIELDS=('account','agent_fingerprint','authentication_fingerprint','authority_epoch',
 'device','key_version','manual_fingerprint','original_fingerprint','platform',
 'protocol','registry_revision','scope','status','tenant','transaction_approval_fingerprint')
_BOUND=('tenant','account','device','key_version','original_fingerprint',
        'authentication_fingerprint','authority_epoch','scope')


@dataclass(frozen=True, slots=True)
class UnverifiedAuthenticationBindingReview:
    candidate: Mapping[str,str]
    snapshot: Mapping[str,str]
    kind: str = 'unverified-authentication-binding-review'


def review_authentication_binding(candidate_wire, snapshot_wire):
    """Compare bounded detached public records, never caller-defined callbacks."""
    try:
        if (type(candidate_wire) is not bytes or type(snapshot_wire) is not bytes
            or not 1<=len(candidate_wire)<=4096 or not 1<=len(snapshot_wire)<=4096):raise ValueError()
        state=json.loads(snapshot_wire.decode('utf-8','strict'))
        if (type(state) is not dict or set(state)!=set(_FIELDS)
            or any(type(state[k]) is not str for k in _FIELDS)
            or json.dumps(state,sort_keys=True,separators=(',',':')).encode()!=snapshot_wire):raise ValueError()
        if (state['protocol']!='imortal-authentication-binding-snapshot-v2' or state['status']!='active'
            or state['platform'] not in ('windows','linux','android','ios','macos')):raise ValueError()
        for name in ('registry_revision','authority_epoch'):
            if re.fullmatch(r'[1-9][0-9]{0,15}',state[name]) is None or int(state[name])>9007199254740991:raise ValueError()
        fingerprints=[state[k] for k in ('original_fingerprint','authentication_fingerprint',
            'transaction_approval_fingerprint','manual_fingerprint','agent_fingerprint')]
        if 'unassigned' in fingerprints[:2]:raise ValueError()
        assigned=[v for v in fingerprints if v!='unassigned']
        if (any(re.fullmatch(r'[a-f0-9]{64}',v) is None or v=='0'*64 for v in assigned)
            or len(set(assigned))!=len(assigned)):raise ValueError()
        candidate=parse_authentication_enrollment_candidate(candidate_wire).record
        if any(candidate[k]!=state[k] for k in _BOUND):raise ValueError()
        return UnverifiedAuthenticationBindingReview(candidate,MappingProxyType(state))
    except Exception:
        raise CustodyDenied('AUTHENTICATION_BINDING_REVIEW_DENIED') from None
