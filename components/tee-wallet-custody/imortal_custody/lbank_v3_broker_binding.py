"""Pending LBank V3 broker-bind transcript and response checks.

The protected caller must supply enrollment and clock inputs, verify approval,
and reserve the durable nonce before any signing effect.
"""

from hashlib import sha256
from hmac import compare_digest
from ipaddress import ip_address
import re

from .common import CustodyDenied, canonical


_PATH = '/api/v3/broker/bind-user'
_ALLOWLIST_QUERY_PATH = '/api/v3/broker/api-key/ips/query'
_ERROR = 'LBANK_V3_BROKER_BINDING_REQUIRED'
_ACK_ERROR = 'LBANK_V3_BROKER_BIND_ACKNOWLEDGMENT_REQUIRED'
_ALLOWLIST_ERROR = 'LBANK_V3_BROKER_ALLOWLIST_READBACK_REQUIRED'
_ALLOWLIST_QUERY_ERROR = 'LBANK_V3_BROKER_ALLOWLIST_QUERY_REQUIRED'
_USER_METHODS = frozenset({'HmacSHA256', 'SHA256withRSA', 'RSASSA-PSS'})
_WINDOW_NS = 5_000_000_000


def _fields(value, expected):
    return (type(value) is dict and len(value) == len(expected)
            and all(type(key) is str for key in value) and set(value) == expected)


def _exact(value, pattern, maximum):
    return type(value) is str and 0 < len(value) <= maximum and re.fullmatch(pattern, value) is not None


def _broker_fields(broker, now_ns):
    if not _fields(broker, {'brokerId', 'nonce', 'timestamp'}):
        raise ValueError()
    broker_id, nonce, timestamp = broker['brokerId'], broker['nonce'], broker['timestamp']
    if (not _exact(broker_id, r'[1-9][0-9]*', 19) or int(broker_id) > 2**63 - 1
            or not _exact(nonce, r'[A-Za-z0-9_-]{16,128}', 128)
            or not _exact(timestamp, r'[1-9][0-9]*', 19)
            or type(now_ns) is not int or now_ns <= 0 or abs(now_ns - int(timestamp)) >= _WINDOW_NS):
        raise ValueError()
    return {'brokerId': broker_id, 'nonce': nonce, 'timestamp': timestamp}


def _transcript(path, unsigned):
    broker = unsigned['brokerAuth']
    body_hash = sha256(canonical(unsigned)).hexdigest()
    return '\n'.join(('POST', path, '', body_hash, broker['timestamp'], broker['nonce'])).encode('ascii')


def lbank_v3_bind_transcript(body, *, expected_user_method, now_ns):
    """Return the immutable message both protected participants must use."""
    try:
        if not _fields(body, {'brokerAuth', 'userAuth'}):
            raise ValueError()
        broker = _broker_fields(body['brokerAuth'], now_ns)
        user = body['userAuth']
        if not _fields(user, {'apiKey', 'signatureMethod'}):
            raise ValueError()
        api_key, method = user['apiKey'], user['signatureMethod']
        if (not _exact(api_key, r'[A-Za-z0-9_-]+', 128)
                or type(expected_user_method) is not str or expected_user_method not in _USER_METHODS
                or type(method) is not str or method != expected_user_method):
            raise ValueError()
        unsigned = {'brokerAuth': broker,
                    'userAuth': {'apiKey': api_key, 'signatureMethod': method}}
        return _transcript(_PATH, unsigned)
    except Exception:
        raise CustodyDenied(_ERROR) from None


def lbank_v3_allowlist_query_transcript(body, *, expected_broker_id, expected_api_key, now_ns):
    """Build the unsigned read-only query for one protected enrollment."""
    try:
        if not _fields(body, {'brokerAuth', 'apiKeys'}):
            raise ValueError()
        broker = _broker_fields(body['brokerAuth'], now_ns)
        keys = body['apiKeys']
        if (type(expected_broker_id) is not str or broker['brokerId'] != expected_broker_id
                or not _exact(expected_api_key, r'[A-Za-z0-9_-]+', 128)
                or type(keys) is not list or len(keys) != 1
                or not _exact(keys[0], r'[A-Za-z0-9_-]+', 128)
                or not compare_digest(keys[0], expected_api_key)):
            raise ValueError()
        return _transcript(_ALLOWLIST_QUERY_PATH, {'brokerAuth': broker, 'apiKeys': [expected_api_key]})
    except ValueError:
        raise CustodyDenied(_ALLOWLIST_QUERY_ERROR) from None


def _successful_reply(reply, http_status):
    return (type(http_status) is int and http_status == 200
            and _fields(reply, {'code', 'message', 'data', 'extras'})
            and type(reply['code']) is int and reply['code'] == 200
            and type(reply['message']) is str
            and (reply['extras'] is None or type(reply['extras']) is dict))


def require_lbank_v3_bind_acknowledgment(reply, *, http_status):
    """Check a decoded reply already correlated by protected transport.

    The reply acknowledges binding only. A separate readback must establish
    the binding and permissions for the exact enrolled credential.
    """
    if (not _successful_reply(reply, http_status)
            or not _fields(reply['data'], {'bound'}) or reply['data']['bound'] is not True):
        raise CustodyDenied(_ACK_ERROR)


def _literal_ip_set(values):
    addresses = set()
    for value in values:
        if not _exact(value, r'[0-9A-Fa-f:.]+', 45):
            raise ValueError()
        addresses.add(ip_address(value))
    if len(addresses) != len(values):
        raise ValueError()
    return addresses


def require_lbank_v3_allowlist_readback(reply, *, http_status, expected_api_key, expected_ips):
    """Check a protected, correlated allowlist reply for one enrolled key.

    Expected addresses come from protected egress policy. This check carries
    no trading, withdrawal, or other permission authority.
    """
    if (not _exact(expected_api_key, r'[A-Za-z0-9_-]+', 128)
            or type(expected_ips) is not tuple or not expected_ips
            or not _successful_reply(reply, http_status)
            or not _fields(reply['data'], {'items'})):
        raise CustodyDenied(_ALLOWLIST_ERROR)
    items = reply['data']['items']
    if type(items) is not list or len(items) != 1 or not _fields(items[0], {'apiKey', 'ips'}):
        raise CustodyDenied(_ALLOWLIST_ERROR)
    item = items[0]
    if (not _exact(item['apiKey'], r'[A-Za-z0-9_-]+', 128)
            or not compare_digest(item['apiKey'], expected_api_key)
            or type(item['ips']) is not list or len(item['ips']) != len(expected_ips)):
        raise CustodyDenied(_ALLOWLIST_ERROR)
    try:
        matches = _literal_ip_set(item['ips']) == _literal_ip_set(expected_ips)
    except ValueError:
        raise CustodyDenied(_ALLOWLIST_ERROR) from None
    if not matches:
        raise CustodyDenied(_ALLOWLIST_ERROR)
