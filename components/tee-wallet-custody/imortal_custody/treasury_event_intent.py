"""I_Mortal PUBLIC pre-key event request codec; never admission or authority.

Native admission must resolve facts independently, reserve the event durably,
then generate/attest a new hardware task key and bind its exact public identity
to the FINAL signing intent. This codec creates no key, reservation or handle.
It cannot be submitted as a legacy native JIT signing request.
"""
from dataclasses import dataclass
import hashlib
import json
import re

from .common import CustodyDenied
from .treasury_jit_intent import ROLES

_IDENTITIES=('tenant','account','device','session','provider','network','audience')
_DIGESTS=('event_id','original_device_identity_digest','exact_operation_digest','consent','nonce')
_FIELDS=frozenset((*_IDENTITIES,*_DIGESTS,'protocol','role','authority_epoch','issued_at','expiry'))
_DOMAIN=b'I-MORTAL:PRE-KEY-EVENT-REQUEST:V1\x00'

def _deny():
    raise CustodyDenied('TREASURY_PRE_KEY_EVENT_INVALID') from None

@dataclass(frozen=True,slots=True)
class PublicPreKeyEventRequest:
    canonical: bytes

    def digest(self):
        return hashlib.sha256(_DOMAIN+self.canonical).hexdigest()

def parse_public_pre_key_event(raw, *, now):
    """Validate public shape/time only; success does not authorize any action."""
    if type(raw)is not bytes or not 1<=len(raw)<=4096 or type(now)is not int or not 0<=now<2**63:
        _deny()
    def pairs(items):
        value={}
        for name,item in items:
            if name in value:_deny()
            value[name]=item
        return value
    try:
        value=json.loads(raw.decode('ascii'),object_pairs_hook=pairs,parse_constant=lambda _: _deny())
    except (ValueError,UnicodeError,RecursionError):
        _deny()
    if type(value)is not dict or set(value)!=_FIELDS:_deny()
    if (type(value['protocol'])is not str or value['protocol']!='imortal-pre-key-event-request-v1'
            or type(value['role'])is not str or value['role'] not in ROLES):_deny()
    for name in _IDENTITIES:
        item=value[name]
        if (type(item)is not str or re.fullmatch(r'[a-z0-9][a-z0-9._:-]{0,127}',item)is None
                or '..' in item):_deny()
    for name in _DIGESTS:
        item=value[name]
        if type(item)is not str or re.fullmatch(r'[0-9a-f]{64}',item)is None or item=='0'*64:_deny()
    if any(type(value[n])is not int or not 0<=value[n]<2**63 for n in ('authority_epoch','issued_at','expiry')):_deny()
    if (value['authority_epoch']==0 or not value['issued_at']<=now<value['expiry']
            or not 0<value['expiry']-value['issued_at']<=60):_deny()
    encoded=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
    return PublicPreKeyEventRequest(encoded)
