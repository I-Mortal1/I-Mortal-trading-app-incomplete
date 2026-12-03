"""I_Mortal unselected public result codec; not authentication or admission.

No native pointers, handles, launch authority or private policy enters this DTO.
Only independently authenticated, account-bound broker results may be supplied.
Matching an outstanding request is necessary, never proof of trusted origin.
"""
import json
import re
from types import MappingProxyType

_FIELDS = frozenset(('protocol', 'request_id', 'state', 'reason'))
_REASONS = {
    'unavailable': frozenset(('not_admitted', 'unsupported', 'expired', 'revoked')),
    'retired': frozenset(('completed', 'cancelled')),
    'retirement_uncertain': frozenset(('cleanup_unconfirmed',)),
}


def _deny():
    raise ValueError('I_Mortal_PUBLIC_WORKLOAD_RESULT_INVALID') from None


def _unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            _deny()
        result[name] = value
    return result


def parse_public_workload_result(wire, *, expected_request_id):
    """Bounded public status only. Never releases or enables a sensitive effect.

    expected_request_id comes from the trusted outstanding-request registry,
    not a model-supplied echo. Account/channel/epoch authentication and freshness
    remain separate required native checks before this parser and at each effect.
    Retired status does not prove that a transaction/order succeeded or reversed.
    """
    if (type(wire) is not bytes or not 1 <= len(wire) <= 512
            or type(expected_request_id) is not str
            or re.fullmatch(r'[a-f0-9]{32}', expected_request_id) is None):
        _deny()
    try:
        value = json.loads(wire.decode('utf-8', errors='strict'),
                           object_pairs_hook=_unique)
        if type(value) is not dict or set(value) != _FIELDS:
            _deny()
        if any(type(item) is not str for item in value.values()):
            _deny()
        if (value['protocol'] != 'I_Mortal.public-workload-result.v1'
                or value['request_id'] != expected_request_id
                or value['state'] not in _REASONS
                or value['reason'] not in _REASONS[value['state']]):
            _deny()
        return MappingProxyType(value)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        _deny()
