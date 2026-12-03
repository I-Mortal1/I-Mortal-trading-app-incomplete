"""Unselected, terminal retirement event for a history replay journal."""

from inspect import getattr_static
from types import FunctionType, MethodType

from .common import CustodyDenied, digest
from .history_request_admission import _EVENT_FIELDS, _STATE, _is_digest
from .journal import AuthorizationJournal, GENESIS


_DENIED = 'PROTECTED_HISTORY_RETIREMENT_DENIED_OR_UNCERTAIN'
_FENCE = 'history-request-admission-retired-v1'


def _fence_event(stream, next_stream, sequence, head):
    return {
        'request_id': digest({'protocol': _FENCE, 'stream': stream}),
        'request_digest': digest({'protocol': _FENCE, 'stream': stream, 'next_stream': next_stream,
                                  'prior_sequence': sequence, 'prior_head': head}),
        'state': _FENCE, 'next_stream': next_stream, 'prior_sequence': sequence, 'prior_head': head,
    }


def is_history_retirement(event, *, stream, next_stream, sequence):
    if (type(event) is not dict or type(sequence) is not int or sequence < 1
            or type(event.get('prior_sequence')) is not int or event['prior_sequence'] != sequence - 1
            or not _is_digest(event.get('prior_head'))
            or (event['prior_sequence'] == 0) != (event['prior_head'] == GENESIS)):
        return False
    return event == _fence_event(stream, next_stream, sequence - 1, event['prior_head'])


def fence_history_admission(journal, *, stream, next_stream, expected_sequence, expected_head, authorize):
    """Stop new burns on this journal and return the exact sealed checkpoint.

    The caller must independently authorize the transition and drain admitted
    operations. This function never selects or provisions the replacement.
    """
    try:
        if (type(journal) is not AuthorizationJournal or journal.stream != stream or journal.db is None
                or not _is_digest(stream) or not _is_digest(next_stream) or stream == next_stream
                or type(expected_sequence) is not int or not 0 <= expected_sequence <= 4096
                or not _is_digest(expected_head) or (expected_sequence == 0) != (expected_head == GENESIS)
                or type(authorize) not in (FunctionType, MethodType)):
            raise ValueError()
        event = _fence_event(stream, next_stream, expected_sequence, expected_head)
        db, anchor = journal.db, journal.anchor
        append, read = AuthorizationJournal._append, AuthorizationJournal._current

        def bound():
            if (getattr_static(journal, 'db') is not db or getattr_static(journal, 'anchor') is not anchor
                    or getattr_static(journal, 'stream') != stream
                    or getattr_static(journal, '_append') is not append
                    or getattr_static(journal, '_current') is not read):
                raise ValueError()

        def require_authorized():
            bound()
            if authorize(event['request_digest']) is not True:
                raise ValueError()
            bound()

        def make(state):
            require_authorized()
            sequence, head, checked = read(journal)
            if ((sequence, head) != (expected_sequence, expected_head) or len(state) != sequence
                    or checked != state):
                raise ValueError()
            for key, row in state.items():
                if (type(row) is not dict or set(row) != _EVENT_FIELDS
                        or row['request_id'] != key or row['state'] != _STATE):
                    raise ValueError()
            return dict(event)

        require_authorized()
        if append(journal, make) != event:
            raise ValueError()
        bound()
        sequence, head, state = read(journal)
        if sequence != expected_sequence + 1 or len(state) != sequence or next(reversed(state)) != event['request_id']:
            raise ValueError()
        if state[event['request_id']] != event or not _is_digest(head):
            raise ValueError()
        require_authorized()
        return {'stream': stream, 'sequence': sequence, 'head': head}
    except Exception:
        raise CustodyDenied(_DENIED) from None
