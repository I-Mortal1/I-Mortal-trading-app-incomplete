"""I_Mortal unselected public binding decoder; never signing authority.

Caller must independently authenticate the exact statement, enroll participants,
verify attestation/currentness and enforce earlier grant/JIT deadlines. A decoded
statement or supplied time is not evidence that any of those checks occurred.
"""
import json
from types import MappingProxyType

_PAIRS = {
    'manual-action': ('device', 'independent-hsm'),
    'direct-bot-activation': ('device', 'independent-hsm'),
    'oneclaw-bnkr-bot': ('oneclaw', 'independent-hsm'),
    'direct-bot-unattended': ('imortal', 'independent-hsm'),
}
_DIGESTS = (
    'account_digest', 'agent_digest', 'device_enrollment_digest',
    'session_digest', 'action_digest', 'grant_digest',
    'participant_a_enrollment_digest', 'participant_b_enrollment_digest',
    'chain_scope_digest', 'limits_digest', 'nonce_digest',
)
_INTEGERS = ('policy_epoch', 'revocation_epoch', 'issued_at_ms', 'expires_at_ms')
_FIELDS = frozenset(_DIGESTS + _INTEGERS + (
    'version', 'route', 'participant_a_role', 'participant_b_role', 'quorum',
))
_MAX_INTEGER = 9007199254740991


def _deny():
    raise ValueError('SIGNING_PARTICIPANT_BINDING_REJECTED')


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _deny()
        result[key] = value
    return result


def _integer(text):
    # Bound conversion before constructing arbitrarily large Python integers.
    if len(text) > 16 or not text.isascii() or not text.isdecimal():
        _deny()
    value = int(text)
    if value > _MAX_INTEGER:
        _deny()
    return value


def _not_integer(_text):
    _deny()


def decode_public_binding(raw, now_ms):
    """Return an immutable data snapshot, not an admitted signing capability."""
    if type(raw) is not bytes or not 1 <= len(raw) <= 8192:
        _deny()
    if type(now_ms) is not int or not 1 <= now_ms <= _MAX_INTEGER:
        _deny()
    try:
        text = raw.decode('ascii')
        statement = json.loads(text, object_pairs_hook=_object,
                               parse_int=_integer, parse_float=_not_integer,
                               parse_constant=_not_integer)
        if type(statement) is not dict or set(statement) != _FIELDS:
            _deny()
        if type(statement['version']) is not int or statement['version'] != 1:
            _deny()
        route = statement['route']
        if type(route) is not str or route not in _PAIRS:
            _deny()
        for key, expected in zip(('participant_a_role', 'participant_b_role'), _PAIRS[route]):
            if type(statement[key]) is not str or statement[key] != expected:
                _deny()
        if type(statement['quorum']) is not str or statement['quorum'] != '2-of-2':
            _deny()
        for key in _DIGESTS:
            value = statement[key]
            if (type(value) is not str or len(value) != 64
                    or value == '0' * 64
                    or any(c not in '0123456789abcdef' for c in value)):
                _deny()
        for key in _INTEGERS:
            if type(statement[key]) is not int or not 1 <= statement[key] <= _MAX_INTEGER:
                _deny()
        issued, expires = statement['issued_at_ms'], statement['expires_at_ms']
        if not issued <= now_ms < expires or not 1 <= expires - issued <= 60000:
            _deny()
        if statement['participant_a_enrollment_digest'] == statement['participant_b_enrollment_digest']:
            _deny()
        return MappingProxyType(statement)
    except (ValueError, TypeError, UnicodeError, RecursionError, KeyError):
        _deny()


def match_public_binding(raw, expected_raw, now_ms, *, authorization_deadline_ms):
    """Compare public data with independent protected expectations.

    expected_raw and the deadline must be constructed by protected admission,
    never echoed from the proposal. This function cannot establish their origin,
    clock trust, JIT/proof authenticity, enrollment or durable consumption.
    Call again at each effect with a newly verified current time/deadline.
    """
    if (type(authorization_deadline_ms) is not int
            or not 1 <= authorization_deadline_ms <= _MAX_INTEGER):
        _deny()
    actual = decode_public_binding(raw, now_ms)
    expected = decode_public_binding(expected_raw, now_ms)
    if actual != expected:
        _deny()
    # Reject an overlong statement rather than silently shortening authority.
    if actual['expires_at_ms'] > authorization_deadline_ms:
        _deny()
    if now_ms >= authorization_deadline_ms:
        _deny()
    return actual
