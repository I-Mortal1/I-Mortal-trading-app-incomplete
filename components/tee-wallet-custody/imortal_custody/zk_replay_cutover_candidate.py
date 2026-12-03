"""Unselected replay cutover for deployments with a retired JIT-only stream.

Trusted deployment supplies the final checkpoint after draining and fencing the
old writer. This adapter checks that checkpoint before and after the paired burn.
It does not attest writer retirement or authorize an operation.
"""

import hashlib
import json

from .I_Mortal_checkpoint_client import SignedCheckpointClient
from .common import CustodyDenied, canonical
from .journal import AuthorizationJournal, GENESIS
from .zk_authorization import bind_zk_statement_to_jit
from .zk_replay_candidate import ZkJitReplayCandidate, _is_digest


_DENIAL = 'ZK_JIT_REPLAY_CUTOVER_DENIED_OR_UNCERTAIN'
_LEGACY_FIELDS = frozenset(('request_id', 'request_digest', 'state', 'reserved_at'))


def _journal_binding(journal, expected_stream):
    if (type(journal) is not AuthorizationJournal or not _is_digest(expected_stream)
            or type(journal.stream) is not str or journal.stream != expected_stream
            or type(journal.anchor) is not SignedCheckpointClient or journal.db is None):
        raise ValueError()
    return journal, journal.stream, journal.anchor, journal.db, journal.path


def _require_bound(binding):
    journal, stream, anchor, db, path = binding
    if (journal.stream is not stream or journal.anchor is not anchor
            or journal.db is not db or journal.path is not path):
        raise ValueError()


def _require_legacy_history(snapshot, checkpoint, slot, now):
    sequence, head, state = snapshot
    if (type(sequence) is not int or not _is_digest(head) or (sequence, head) != checkpoint
            or type(state) is not dict or len(state) != sequence):
        raise ValueError()
    for key, event in state.items():
        if (not _is_digest(key) or type(event) is not dict
                or any(type(field) is not str for field in event) or event.keys() != _LEGACY_FIELDS
                or not _is_digest(event['request_id']) or event['request_id'] != key
                or not _is_digest(event['request_digest']) or type(event['state']) is not str
                or event['state'] != 'treasury-jit-reserved-v1'
                or type(event['reserved_at']) is not int or not 0 <= event['reserved_at'] <= now):
            raise ValueError()
    if slot in state:
        raise ValueError()


class FrozenLegacyZkJitReplayCandidate:
    def __init__(self, *, legacy_journal, legacy_stream, legacy_checkpoint,
                 paired_journal, paired_stream, clock):
        try:
            legacy = _journal_binding(legacy_journal, legacy_stream)
            paired = _journal_binding(paired_journal, paired_stream)
            if (legacy_stream == paired_stream or legacy[3] is paired[3] or legacy[4] == paired[4]
                    or not callable(clock) or type(legacy_checkpoint) is not tuple
                    or len(legacy_checkpoint) != 2):
                raise ValueError()
            sequence, head = legacy_checkpoint
            if (type(sequence) is not int or not 0 <= sequence < 2**63 or not _is_digest(head)
                    or (sequence == 0) != (head == GENESIS)):
                raise ValueError()
            self._resources = (legacy, paired, legacy_checkpoint, clock)
        except Exception:
            raise CustodyDenied(_DENIAL) from None

    def burn(self, statement_raw, expected_statement, intent_raw):
        """Reject legacy reuse and confirm the frozen checkpoint around the new burn."""
        resources = self._resources
        legacy, paired, checkpoint, clock = resources
        last = 0

        def require_bound():
            if self._resources is not resources:
                raise ValueError()
            _require_bound(legacy)
            _require_bound(paired)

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
            expiry = json.loads(statement.encoded)['expiry']
            intent = json.loads(intent_raw)
            # Match the existing JIT-only reservation slot byte for byte.
            slot = hashlib.sha256(b'I-MORTAL:TREASURY-JIT-NONCE:V1\x00' + canonical({
                'tenant': intent['tenant'], 'account': intent['account'], 'nonce': intent['nonce'],
            })).hexdigest()

            def verify_legacy():
                require_bound()
                state = AuthorizationJournal._current(legacy[0])
                now = read_time()
                if now >= expiry:
                    raise ValueError()
                _require_legacy_history(state, checkpoint, slot, now)

            verify_legacy()
            ZkJitReplayCandidate(journal=paired[0], expected_stream=paired[1], clock=read_time).burn(
                statement_raw, expected_statement, intent_raw)
            verify_legacy()
        except Exception:
            raise CustodyDenied(_DENIAL) from None
