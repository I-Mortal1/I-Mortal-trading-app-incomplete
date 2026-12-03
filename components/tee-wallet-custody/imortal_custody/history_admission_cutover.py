"""Unselected history admission cutover from independently fenced streams."""

from inspect import getattr_static
from types import FunctionType, MethodType

from .common import CustodyDenied, digest, snapshot_public_json
from .history_admission_fence import is_history_retirement
from .history_request_admission import (
    AnchoredHistoryRequestAdmission, _EVENT_FIELDS, _STATE, _is_digest, history_request_binding,
)
from .journal import AuthorizationJournal, GENESIS


_DENIED = 'PROTECTED_HISTORY_CUTOVER_DENIED_OR_UNCERTAIN'


def _selection(value):
    value = snapshot_public_json(value)
    if (type(value) is not dict or set(value) != {'generation', 'activeStream', 'retired'}
            or type(value['generation']) is not int or not 1 <= value['generation'] <= 2**53 - 1
            or not _is_digest(value['activeStream']) or type(value['retired']) is not list
            or len(value['retired']) != value['generation'] - 1 or len(value['retired']) > 8):
        raise ValueError()
    streams = {value['activeStream']}
    for row in value['retired']:
        if (type(row) is not dict or set(row) != {'stream', 'sequence', 'head'}
                or not _is_digest(row['stream']) or row['stream'] in streams
                or type(row['sequence']) is not int or not 1 <= row['sequence'] <= 4097
                or not _is_digest(row['head']) or row['head'] == GENESIS):
            raise ValueError()
        streams.add(row['stream'])
    return value


class AnchoredHistoryAdmissionCutover:
    """Check the selected generation and its entire frozen replay history.

    The host must fence and drain old writers before its independent authority
    selects a replacement. This port checks the exact published roster and
    checkpoint heads. Provisioning and fence attestation are outside this port.
    """

    def __init__(self, *, selection, read_selection, active, retired, verify, clock, max_events):
        try:
            expected = _selection(selection)
            if (any(type(port) not in (FunctionType, MethodType) for port in (read_selection, verify, clock))
                    or type(retired) is not tuple or len(retired) != len(expected['retired'])):
                raise ValueError()
            streams = [expected['activeStream'], *(row['stream'] for row in expected['retired'])]
            resources = []
            for stream, journal in zip(streams, (active, *retired), strict=True):
                if type(journal) is not AuthorizationJournal or journal.stream != stream or journal.db is None:
                    raise ValueError()
                resources.append((journal, stream, journal.db, journal.anchor, journal.path,
                                  MethodType(AuthorizationJournal._current, journal)))
            if (len({id(binding[2]) for binding in resources}) != len(resources)
                    or len({binding[4].resolve() for binding in resources}) != len(resources)):
                raise ValueError()
            self._expected, self._read_selection = expected, read_selection
            self._resources = tuple(resources)
            self._verify, self._clock = verify, clock
            self._admission = AnchoredHistoryRequestAdmission(
                journal=active, expected_stream=streams[0], verify=self._verify_current,
                clock=clock, max_events=max_events,
            )
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def _check_selection(self):
        if _selection(self._read_selection()) != self._expected:
            raise ValueError()
        for journal, stream, db, anchor, path, read in self._resources:
            if (getattr_static(journal, 'stream') != stream or getattr_static(journal, 'db') is not db
                    or getattr_static(journal, 'anchor') is not anchor or getattr_static(journal, 'path') is not path
                    or getattr_static(journal, '_current') is not read.__func__):
                raise ValueError()

    def _verify_current(self, binding):
        self._check_selection()
        lease = self._verify(binding)
        self._check_selection()
        return lease

    def _check_retired(self, slot, minimum_time):
        self._check_selection()
        now = self._clock()
        if type(now) is not int or not minimum_time <= now <= 2**53 - 1:
            raise ValueError()
        retired = self._expected['retired']
        successors = [row['stream'] for row in retired[1:]] + [self._expected['activeStream']]
        for binding, checkpoint, successor in zip(self._resources[1:], retired, successors[:len(retired)], strict=True):
            sequence, head, state = binding[-1]()
            if ((sequence, head) != (checkpoint['sequence'], checkpoint['head'])
                    or type(state) is not dict or len(state) != sequence or slot in state):
                raise ValueError()
            fence = next(reversed(state))
            if (state[fence].get('request_id') != fence
                    or not is_history_retirement(state[fence], stream=checkpoint['stream'],
                                                 next_stream=successor, sequence=sequence)):
                raise ValueError()
            for key, row in state.items():
                if key == fence:
                    continue
                if (not _is_digest(key) or type(row) is not dict or set(row) != _EVENT_FIELDS
                        or row['request_id'] != key or row['state'] != _STATE
                        or not _is_digest(row['request_digest']) or not _is_digest(row['binding_digest'])
                        or type(row['burned_at']) is not int or not 0 <= row['burned_at'] <= now):
                    raise ValueError()
        self._check_selection()
        return now

    def authorize_request(self, owner, *, scope, operation, nonce, request_digest):
        try:
            owner, scope = snapshot_public_json(owner), snapshot_public_json(scope)
            history_request_binding(owner, scope=scope, operation=operation, nonce=nonce,
                                    request_digest=request_digest)
            slot = digest({'protocol': 'imortal-history-request-nonce-v1', 'nonce': nonce})
            started = self._check_retired(slot, 0)
            if self._admission.authorize_request(owner, scope=scope, operation=operation, nonce=nonce,
                                                 request_digest=request_digest) is not True:
                raise ValueError()
            self._check_retired(slot, started)
            return True
        except Exception:
            raise CustodyDenied(_DENIED) from None
