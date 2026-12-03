"""Unselected anchored reply-delivery evidence for one history replay stream."""

from inspect import getattr_static
from types import FunctionType, MethodType

from .common import CustodyDenied, digest, snapshot_public_json
from .history_request_admission import _is_digest
from .journal import AuthorizationJournal


_DENIED = 'PROTECTED_HISTORY_DELIVERY_EVIDENCE_DENIED_OR_UNCERTAIN'
_PENDING = 'history-reply-delivery-pending-v1'
_ACK = 'history-reply-delivery-acknowledged-v1'
_RECOVERED = 'history-reply-delivery-recovered-v1'
_FENCED = 'history-reply-delivery-transport-fenced-v1'
_FIELDS = frozenset({'request_id', 'request_digest', 'replay_stream', 'state'})
_RESOLUTIONS = {'acknowledged': _RECOVERED, 'transport-fenced': _FENCED}


class HistoryDeliveryLedger:
    """Persist only exact reply digests, with an independent checkpoint.

    Pending delivery survives process failure. A recovered worker must not
    retransmit or treat a pending record as an acknowledgement.
    """

    def __init__(self, *, journal, stream, replay_stream, max_replies):
        if (type(journal) is not AuthorizationJournal or journal.db is None
                or not _is_digest(stream) or journal.stream != stream
                or not _is_digest(replay_stream) or replay_stream == stream
                or type(max_replies) is not int or not 1 <= max_replies <= 4096):
            raise CustodyDenied(_DENIED)
        self._journal, self._stream, self._replay_stream = journal, stream, replay_stream
        self._db, self._anchor, self._limit = journal.db, journal.anchor, max_replies
        self._append = MethodType(AuthorizationJournal._append, journal)
        self._read = MethodType(AuthorizationJournal._current, journal)
        self._check()

    @property
    def replay_stream(self):
        return self._replay_stream

    def _check(self):
        if (getattr_static(self._journal, 'db') is not self._db
                or getattr_static(self._journal, 'anchor') is not self._anchor
                or getattr_static(self._journal, 'stream') != self._stream
                or getattr_static(self._journal, '_append') is not self._append.__func__
                or getattr_static(self._journal, '_current') is not self._read.__func__):
            raise CustodyDenied(_DENIED)

    def _slot(self, reply_digest):
        if not _is_digest(reply_digest):
            raise ValueError()
        return digest({'protocol': 'imortal-history-reply-delivery-slot-v1',
                       'stream': self._replay_stream, 'reply_digest': reply_digest})

    def _states(self, state):
        if type(state) is not dict or len(state) > self._limit:
            raise ValueError()
        pending = set()
        for key, row in state.items():
            if type(row) is not dict:
                raise ValueError()
            status = row.get('state')
            recovered = status in (_RECOVERED, _FENCED)
            fields = _FIELDS | {'evidence_digest'} if recovered else _FIELDS
            if (set(row) != fields or row['request_id'] != key
                    or row['replay_stream'] != self._replay_stream
                    or self._slot(row['request_digest']) != key
                    or status not in (_PENDING, _ACK, _RECOVERED, _FENCED)
                    or recovered and not _is_digest(row['evidence_digest'])):
                raise ValueError()
            if status == _PENDING:
                pending.add(key)
        return pending

    def _current(self):
        self._check()
        sequence, _, state = self._read()
        self._check()
        pending = self._states(state)
        if sequence != 2 * len(state) - len(pending):
            raise ValueError()
        return state, pending

    def require_clear(self):
        """Check quiescence. Return false when the stream can only retire."""
        try:
            state, pending = self._current()
            if pending:
                raise ValueError()
            return all(row['state'] != _FENCED for row in state.values())
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def _record(self, reply_digest, *, acknowledged):
        try:
            self._check()
            slot = self._slot(reply_digest)
            event = {'request_id': slot, 'request_digest': reply_digest,
                     'replay_stream': self._replay_stream, 'state': _ACK if acknowledged else _PENDING}

            def make(state):
                self._check()
                pending = self._states(state)
                if acknowledged:
                    if slot not in pending:
                        raise ValueError()
                elif (slot in state or len(state) >= self._limit
                      or any(row['state'] == _FENCED for row in state.values())):
                    raise ValueError()
                return dict(event)

            if self._append(make) != event or self._current()[0].get(slot) != event:
                raise ValueError()
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def prepare(self, reply_digest):
        self._record(reply_digest, acknowledged=False)

    def acknowledge(self, reply_digest):
        self._record(reply_digest, acknowledged=True)

    def resolve_pending(self, evidence, *, authorize):
        """Resolve exactly one pending reply against independently verified evidence."""
        try:
            value = snapshot_public_json(evidence)
            if (type(authorize) not in (FunctionType, MethodType) or type(value) is not dict
                    or set(value) != {'replyDigest', 'proofDigest', 'resolution', 'sequence', 'head'}
                    or type(value['resolution']) is not str or value['resolution'] not in _RESOLUTIONS
                    or not _is_digest(value['proofDigest']) or not _is_digest(value['head'])
                    or type(value['sequence']) is not int or not 1 <= value['sequence'] <= 2 * self._limit):
                raise ValueError()
            reply_digest = value['replyDigest']
            slot = self._slot(reply_digest)
            binding = digest({'protocol': 'imortal-history-delivery-recovery-v1',
                              'delivery_stream': self._stream, 'replay_stream': self._replay_stream,
                              'evidence': value})
            event = {'request_id': slot, 'request_digest': reply_digest, 'replay_stream': self._replay_stream,
                     'state': _RESOLUTIONS[value['resolution']], 'evidence_digest': binding}

            def require_exact_pending():
                self._check()
                sequence, head, state = self._read()
                pending = self._states(state)
                if ((sequence, head) != (value['sequence'], value['head']) or slot not in pending
                        or sequence != 2 * len(state) - len(pending)):
                    raise ValueError()
                return state

            def require_authorized():
                self._check()
                if authorize(binding) is not True:
                    raise ValueError()
                self._check()

            def make(state):
                require_authorized()
                if require_exact_pending() != state:
                    raise ValueError()
                return dict(event)

            require_exact_pending()
            require_authorized()
            if self._append(make) != event or self._current()[0].get(slot) != event:
                raise ValueError()
            require_authorized()
        except Exception:
            raise CustodyDenied(_DENIED) from None
