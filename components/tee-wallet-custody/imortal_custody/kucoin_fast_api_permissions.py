"""Pending protected KuCoin Fast API V3 permission checks.

The host must independently bind the callback to its current one-use flow and
authenticate the readback using the exact enrolled credential. Only projected
permission metadata reaches these checks.
"""

from hmac import compare_digest
import re

from .common import CustodyDenied, canonical, hex_digest, snapshot_public_json


_ERROR = 'KUCOIN_FAST_API_SPOT_PERMISSION_REQUIRED'
_CALLBACK_FLAGS = {
    'API_COMMON': True,
    'API_SPOT': True,
    'API_MARGIN': False,
    'API_FUTURES': False,
    'API_EARN': False,
    'API_TRANSFER': False,
    'API_WITHDRAW_OAUTH': False,
}
_IDENTITY = {'credentialRef', 'accountUid', 'siteType'}
_KEY_IDENTIFIER = re.compile(r'[A-Za-z0-9_-]{1,128}')


def _require_exact_spot_flags(value):
    if (type(value) is not dict or set(value) != set(_CALLBACK_FLAGS)
            or any(value[name] is not expected for name, expected in _CALLBACK_FLAGS.items())):
        raise ValueError()


def require_kucoin_fast_api_spot_callback(flags):
    """Check normalized flags from the authenticated callback before exchange."""
    try:
        _require_exact_spot_flags(snapshot_public_json(flags))
        return True
    except Exception:
        raise CustodyDenied(_ERROR) from None


def kucoin_fast_api_spot_key_request_body(callback_permissions):
    """Encode all permission metadata from an authenticated, one-use callback.

    The protected caller supplies the complete permission portion, including
    any withdrawal adjuncts. It must keep code, state, and tokens separate.
    """
    try:
        value = snapshot_public_json(callback_permissions)
        if type(value) is not dict or set(value) != {'authGroupMap'}:
            raise ValueError()
        _require_exact_spot_flags(value['authGroupMap'])
        return canonical(value)
    except Exception:
        raise CustodyDenied(_ERROR) from None


def require_kucoin_fast_api_spot_readback(expected_identity, observation):
    """Check the protected projection of Get API Key Info for the same key."""
    try:
        identity, row = snapshot_public_json([expected_identity, observation])
        if (type(identity) is not dict or set(identity) != _IDENTITY
                or type(row) is not dict or set(row) != _IDENTITY | {'apiVersion', 'permission'}
                or hex_digest(identity['credentialRef']) == '0' * 64
                or type(identity['accountUid']) is not str or re.fullmatch(r'[1-9][0-9]{0,31}', identity['accountUid']) is None
                or type(identity['siteType']) is not str or re.fullmatch(r'[a-z][a-z0-9-]{0,31}', identity['siteType']) is None
                or any(row[key] != identity[key] for key in _IDENTITY)
                or type(row['apiVersion']) is not int or row['apiVersion'] != 3
                or type(row['permission']) is not str or row['permission'] not in ('General,Spot', 'Spot,General')):
            raise ValueError()
        return True
    except Exception:
        raise CustodyDenied(_ERROR) from None


def _successful_data(reply, http_status):
    if (type(http_status) is not int or http_status != 200
            or type(reply) is not dict or any(type(field) is not str for field in reply)
            or type(reply.get('code')) is not str or reply['code'] != '200000'):
        raise ValueError()
    data = reply.get('data')
    if type(data) is not dict or any(type(field) is not str for field in data):
        raise ValueError()
    return data


def require_kucoin_fast_api_classic_key_info(reply, *, http_status, expected_api_key, expected_identity):
    """Check a decoded Classic key-info reply inside protected custody.

    The caller must correlate the authenticated reply to the request sent with
    the enrolled credential. Only the identity and permission fields reach the
    public-metadata validator. Source IP policy requires separate evidence.
    """
    try:
        if (type(expected_api_key) is not str or len(expected_api_key) > 128
                or _KEY_IDENTIFIER.fullmatch(expected_api_key) is None):
            raise ValueError()
        data = _successful_data(reply, http_status)
        key, uid = data.get('apiKey'), data.get('uid')
        if (type(key) is not str or len(key) > 128 or _KEY_IDENTIFIER.fullmatch(key) is None
                or not compare_digest(key, expected_api_key)
                or type(uid) is not int or not 0 < uid < 10**32):
            raise ValueError()
        identity = snapshot_public_json(expected_identity)
        require_kucoin_fast_api_spot_readback(identity, {
            'credentialRef': identity['credentialRef'], 'accountUid': str(uid), 'siteType': data.get('siteType'),
            'apiVersion': data.get('apiVersion'), 'permission': data.get('permission'),
        })
    except Exception:
        raise CustodyDenied(_ERROR) from None


def require_kucoin_fast_api_classic_enrollment(mode_reply, key_reply, *, mode_http_status,
                                              key_http_status, expected_api_key, expected_identity):
    """Require both readbacks from the same authenticated credential.

    Protected transport must bind mode_reply to GET /api/ua/v2/account/mode
    and key_reply to the Classic key-info endpoint for that credential.
    """
    try:
        mode = _successful_data(mode_reply, mode_http_status).get('selfAccountMode')
        if type(mode) is not str or mode != 'CLASSIC':
            raise ValueError()
        require_kucoin_fast_api_classic_key_info(
            key_reply, http_status=key_http_status, expected_api_key=expected_api_key,
            expected_identity=expected_identity,
        )
    except Exception:
        raise CustodyDenied(_ERROR) from None
