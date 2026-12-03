"""Unselected one-use accounting for a bound public JIT/ZK statement pair.

Only a protected authority that independently verified the proof, exact intent,
and current authorization may call this candidate. A completed burn conveys no
authority to sign. All callers must share the same independently enrolled stream
for the replay domain, including across routes and circuit/key rotations.
"""

import json
import re

from .I_Mortal_checkpoint_client import SignedCheckpointClient
from .common import CustodyDenied, digest
from .journal import AuthorizationJournal
from .zk_authorization import bind_zk_statement_to_jit


_STATE = 'zk-jit-replay-burned-v1'
_FIELDS = frozenset(('request_id', 'nonce_slot', 'request_digest', 'burned_at', 'state'))
_DENIAL = 'ZK_JIT_REPLAY_DENIED_OR_UNCERTAIN'


def _is_digest(value):
    return (type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None
            and value != '0' * 64)


def _checked_nonce_slots(state, now):
    if type(state) is not dict:
        raise ValueError()
    nonce_slots = set()
    for slot, event in state.items():
        if (not _is_digest(slot) or type(event) is not dict
                or any(type(field) is not str for field in event) or event.keys() != _FIELDS
                or not all(_is_digest(event[field]) for field in
                           ('request_id', 'nonce_slot', 'request_digest'))
                or event['request_id'] != slot or type(event['state']) is not str
                or event['state'] != _STATE or type(event['burned_at']) is not int
                or not 0 <= event['burned_at'] <= now or event['nonce_slot'] in nonce_slots):
            raise ValueError()
        nonce_slots.add(event['nonce_slot'])
    return nonce_slots


class ZkJitReplayCandidate:
    def __init__(self, *, journal, expected_stream, clock):
        if (not _is_digest(expected_stream) or type(journal) is not AuthorizationJournal
                or type(journal.stream) is not str or journal.stream != expected_stream
                or type(journal.anchor) is not SignedCheckpointClient or not callable(clock)):
            raise CustodyDenied(_DENIAL)
        self._resources = (journal, journal.anchor, journal.stream, journal.db, clock)

    def burn(self, statement_raw, expected_statement, intent_raw):
        """Commit both replay identifiers in one event and confirm anchor readback."""
        resources = self._resources
        journal, anchor, stream, db, clock = resources

        def require_bound():
            if (self._resources is not resources or journal.anchor is not anchor
                    or journal.stream is not stream or journal.db is not db):
                raise ValueError()

        last = 0

        def read_time():
            nonlocal last
            require_bound()
            now = clock()
            require_bound()
            if type(now) is not int or not last <= now < 2**63:
                raise ValueError()
            last = now
            return now

        try:
            statement = bind_zk_statement_to_jit(
                statement_raw, expected_statement, intent_raw, now=read_time())
            zk = json.loads(statement.encoded)
            intent = json.loads(intent_raw)
            # Neither slot changes when the proof, operation, authority epoch,
            # circuit, or participant changes. The nonce is account-scoped.
            slot = digest({'protocol': 'imortal-zk-nullifier-slot-v1',
                           'nullifier': zk['nullifier']})
            nonce_slot = digest({'protocol': 'imortal-zk-jit-nonce-slot-v1',
                                 'tenant': intent['tenant'], 'account': intent['account'],
                                 'nonce': intent['nonce']})

            def fresh():
                now = read_time()
                if now >= zk['expiry']:
                    raise ValueError()
                return now

            expected = {}

            def make_event(state):
                now = fresh()
                nonce_slots = _checked_nonce_slots(state, now)
                if slot in state or nonce_slot in nonce_slots:
                    raise ValueError()
                expected.update(request_id=slot, nonce_slot=nonce_slot, state=_STATE,
                                request_digest=statement.digest(), burned_at=now)
                return dict(expected)

            event = AuthorizationJournal._append(journal, make_event)
            _checked_nonce_slots({slot: event}, fresh())
            if event != expected:
                raise ValueError()
            sequence, head, state = AuthorizationJournal._current(journal)
            _checked_nonce_slots(state, fresh())
            if (type(sequence) is not int or sequence != len(state) or not _is_digest(head)
                    or state.get(slot) != expected):
                raise ValueError()
            fresh()
        except Exception:
            raise CustodyDenied(_DENIAL) from None
