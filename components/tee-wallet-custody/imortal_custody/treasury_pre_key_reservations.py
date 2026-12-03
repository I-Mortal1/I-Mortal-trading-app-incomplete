"""I_Mortal native-only PRE-KEY event accounting, never signing authority.

Trusted factory supplies a dedicated independently anchored AuthorizationJournal.
No app/model port may construct this object or submit arbitrary intents to it.
The native authority must authenticate all intent facts before reservation and
recheck revocation, deadline and exact bindings after durable anchoring. This
module issues no handle, grant, signature or authorization boolean.
"""
import hashlib
import json
import re

from .common import CustodyDenied, canonical
from .treasury_event_intent import parse_public_pre_key_event

_FIELDS = frozenset(('request_id', 'request_digest', 'event_ref', 'state', 'reserved_at'))
_STATE = 'treasury-pre-key-event-reserved-v1'


def _digest(value):
    return type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def _check_state(state, now):
    if type(state) is not dict:
        raise CustodyDenied('TREASURY_PRE_KEY_DEDICATED_STREAM_REQUIRED')
    events=set()
    for request_id, event in state.items():
        if (not _digest(request_id) or type(event) is not dict or
                any(type(name) is not str for name in event) or set(event) != _FIELDS or
                type(event['state']) is not str or not _digest(event['request_id']) or
                not _digest(event['request_digest']) or not _digest(event['event_ref']) or
                type(event['reserved_at']) is not int or not 0 <= event['reserved_at'] < 1 << 63):
            raise CustodyDenied('TREASURY_PRE_KEY_DEDICATED_STREAM_REQUIRED')
        # Compare only validated primitives: adapter-returned active objects
        # must not execute equality hooks inside the trusted reservation path.
        if event['state'] != _STATE or event['request_id'] != request_id:
            raise CustodyDenied('TREASURY_PRE_KEY_DEDICATED_STREAM_REQUIRED')
        if event['reserved_at'] > now:
            raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_CLOCK_ROLLBACK')
        if event['event_ref'] in events:
            raise CustodyDenied('TREASURY_PRE_KEY_DEDICATED_STREAM_REQUIRED')
        events.add(event['event_ref'])


class TreasuryPreKeyEventReservationLedger:
    def __init__(self, *, journal, clock):
        # Internal typed composition only; accepting fixture journals cannot
        # establish durable storage, independent trust or production acceptance.
        self._journal = journal
        if not callable(clock):
            raise CustodyDenied('TREASURY_PRE_KEY_TRUSTED_CLOCK_REQUIRED')
        self._clock = clock

    def reserve(self, raw_intent):
        try:
            now = self._clock()
        except Exception:
            raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_CLOCK_UNAVAILABLE') from None
        intent = parse_public_pre_key_event(raw_intent, now=now)
        public = json.loads(intent.canonical)
        last = now

        def fresh():
            nonlocal last
            try:
                checked = self._clock()
            except Exception:
                raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_CLOCK_UNAVAILABLE') from None
            if type(checked) is not int or not last <= checked < public['expiry']:
                raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_EXPIRED_OR_CLOCK_CHANGED')
            last = checked
            return checked
        # Reusing a nonce for another role/device/operation/audience/epoch must
        # not create a fresh reservation within the same tenant/account.
        key = hashlib.sha256(b'I-MORTAL:PRE-KEY-EVENT-NONCE:V1\x00' + canonical({
            'tenant': public['tenant'], 'account': public['account'], 'nonce': public['nonce'],
        })).hexdigest()
        event_ref=hashlib.sha256(b'I-MORTAL:PRE-KEY-EVENT-ID:V1\x00'+canonical({
            'tenant':public['tenant'],'account':public['account'],'event_id':public['event_id'],
        })).hexdigest()
        expected = {'request_id': key, 'request_digest': intent.digest(), 'event_ref':event_ref,
                    'state': _STATE, 'reserved_at': now}

        def make(state):
            _check_state(state, fresh())
            if key in state:
                raise CustodyDenied('TREASURY_PRE_KEY_NONCE_ALREADY_RESERVED')
            if any(event['event_ref']==event_ref for event in state.values()):
                raise CustodyDenied('TREASURY_PRE_KEY_EVENT_ALREADY_RESERVED')
            return dict(expected)

        try:
            result = self._journal._append(make)
            _check_state({key: result}, now)
            if result != expected:
                raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_UNCERTAIN')
            fresh()
            # Re-read through the journal's independent-anchor check. A returned
            # event or local commit alone is not confirmed durable reservation.
            snapshot = self._journal._current()
            observed_at = fresh()
            if (type(snapshot) is not tuple or len(snapshot) != 3 or
                    type(snapshot[0]) is not int or not 0 < snapshot[0] < 1 << 63 or not _digest(snapshot[1])):
                raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_UNCERTAIN')
            state = snapshot[2]
            _check_state(state, observed_at)
            # This dedicated stream only appends previously unseen nonce IDs.
            # A collapsed/omitted projection cannot represent its full history.
            if snapshot[0] != len(state):
                raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_UNCERTAIN')
            if state.get(key) != expected:
                raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_UNCERTAIN')
            fresh()
        except Exception:
            # Adapter denials are untrusted diagnostics too. Do not propagate
            # their message, arguments or formatting hooks to callers/logs.
            raise CustodyDenied('TREASURY_PRE_KEY_RESERVATION_UNCERTAIN') from None
        # Deliberately no caller-visible receipt/capability or signing output.
