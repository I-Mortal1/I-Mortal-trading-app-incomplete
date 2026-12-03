"""Classic Bitget subaccount evidence, for use after authenticated TEE egress."""
from hashlib import sha256
from hmac import compare_digest
from ipaddress import ip_address
import re
from types import MappingProxyType

from .common import CustodyDenied, digest, snapshot_public_json, strict_json
from .https_egress import HttpsRoute, protected_egress_broker
from .private_records import snapshot_record_scope
from .treasury_jit import require_accepted_treasury_jit_signing

ROUTE = 'bitget-classic-subaccount-key-list'
ORIGIN = 'https://api.bitget.com'
PATH = '/api/v2/user/virtual-subaccount-apikey-list'
RESPONSE_LIMIT = 32768
CREDENTIAL_HEADERS = frozenset({'access-key', 'access-sign', 'access-passphrase', 'access-timestamp'})
_SUBACCOUNT_UID = re.compile(r'[1-9][0-9]{0,31}')
_DIGEST = re.compile(r'[0-9a-f]{64}')


def candidate_permission_route(*, peer_ip, certificate_sha256, policy_digest):
    return HttpsRoute(
        origin=ORIGIN, peer_ip=peer_ip, certificate_sha256=certificate_sha256,
        policy_digest=policy_digest, operations=frozenset({('GET', PATH)}),
        classifications=frozenset({'private-user'}),
        query_fields=frozenset({'subAccountUid'}),
        credential_headers=CREDENTIAL_HEADERS,
        response_limit=RESPONSE_LIMIT,
    )


def permission_request(request, payload, *, subaccount_uid):
    """Bind the read-only lookup to the independently enrolled subaccount."""
    if type(subaccount_uid) is not str or _SUBACCOUNT_UID.fullmatch(subaccount_uid) is None:
        return False
    try:
        request, payload = snapshot_public_json([request, payload])
        return (type(request) is dict
                and request.get('protocol') == 'imortal-egress-request-v1'
                and request.get('route') == ROUTE and request.get('origin') == ORIGIN
                and request.get('method') == 'GET' and request.get('path') == PATH
                and request.get('classification') == 'private-user'
                and payload == {'subAccountUid': subaccount_uid}
                and request.get('payload_digest') == digest(payload))
    except (ValueError, RuntimeError):
        return False


def snapshot_credential_pair(main_scope, trading_scope):
    main_scope = snapshot_record_scope(main_scope)
    trading_scope = snapshot_record_scope(trading_scope)
    if (main_scope.purpose != 'connection' or trading_scope.purpose != 'connection'
            or main_scope.tenant_ref != trading_scope.tenant_ref
            or main_scope.record_ref == trading_scope.record_ref
            or main_scope.key_ref == trading_scope.key_ref):
        raise CustodyDenied('BITGET_PROTECTED_CREDENTIAL_BINDING_REQUIRED')
    return main_scope, trading_scope


def permission_authentication_input(request, payload, *, subaccount_uid, timestamp_ms,
                                    now_ms, main_scope, trading_scope):
    """Build the exact provider message and detach the isolated main record scope."""
    try:
        if (not permission_request(request, payload, subaccount_uid=subaccount_uid)
                or type(timestamp_ms) is not int or type(now_ms) is not int
                or not 0 < timestamp_ms <= now_ms < 10**16
                or now_ms - timestamp_ms >= 5000):
            raise ValueError()
        main_scope, _ = snapshot_credential_pair(main_scope, trading_scope)
        message = f'{timestamp_ms}GET{PATH}?subAccountUid={subaccount_uid}'
        return main_scope, message.encode('ascii')
    except (ValueError, RuntimeError):
        raise CustodyDenied('BITGET_PROTECTED_CREDENTIAL_BINDING_REQUIRED') from None


def snapshot_bitget_authentication_headers(headers, *, timestamp_ms):
    """Keep the protected header timestamp identical to the signed timestamp."""
    if type(headers) is not dict or len(headers) != len(CREDENTIAL_HEADERS):
        raise ValueError()
    headers = headers.copy()
    if (any(type(name) is not str for name in headers) or set(headers) != CREDENTIAL_HEADERS
            or any(type(value) is not str or not 1 <= len(value) <= 4096
                   or not value.strip() or any(not 32 <= ord(char) <= 126 for char in value)
                   for value in headers.values())
            or type(timestamp_ms) is not int or not 0 < timestamp_ms < 10**16
            or headers['access-timestamp'] != str(timestamp_ms)):
        raise ValueError()
    return headers


class BitgetPermissionHandler:
    """Candidate handler for a request-owned protected runtime."""

    def __init__(self, *, registry, subaccount_uid, subject_digest):
        self._prepare = getattr(registry, 'prepare_permission_egress', None)
        if (not callable(self._prepare) or type(subaccount_uid) is not str
                or _SUBACCOUNT_UID.fullmatch(subaccount_uid) is None
                or type(subject_digest) is not str or _DIGEST.fullmatch(subject_digest) is None):
            raise CustodyDenied('BITGET_PERMISSION_EVIDENCE_REQUIRED')
        self._subaccount_uid = subaccount_uid
        self._subject_digest = subject_digest

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (type(request) is not dict or request.get('venue_id') != 'bitget'
                    or request.get('action') not in ('exchange.probe', 'exchange.permissions')
                    or request.get('subject_digest') != self._subject_digest
                    or authorize() is not True):
                raise ValueError()
            subject, action = request['subject_digest'], request['action']
            bundle = snapshot_public_json(self._prepare(request, intent))
            if (type(bundle) is not dict
                    or set(bundle) != {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}
                    or not permission_request(bundle['request'], bundle['payload'],
                                              subaccount_uid=self._subaccount_uid)
                    or bundle['request'].get('subject_digest') != subject
                    or authorize() is not True):
                raise ValueError()
            result = snapshot_public_json(egress.execute(**bundle, parent_authorize=authorize))
            if (type(result) is not dict or set(result) != {'verified'}
                    or result['verified'] is not True or authorize() is not True):
                raise ValueError()
            if action == 'exchange.probe':
                return {'authenticated': True, 'permissionVerificationRequired': True}
            return {'verified': True}
        except Exception:
            raise CustodyDenied('BITGET_PERMISSION_EVIDENCE_REQUIRED') from None


class BitgetPermissionCredentials:
    """Delegate authentication to the protected main-account signer."""

    def __init__(self, *, subaccount_uid, subject_digest, main_scope, trading_scope,
                 binding_for_egress, clock_ms, sign_headers):
        if (type(subaccount_uid) is not str or _SUBACCOUNT_UID.fullmatch(subaccount_uid) is None
                or type(subject_digest) is not str or _DIGEST.fullmatch(subject_digest) is None
                or not all(callable(port) for port in (binding_for_egress, clock_ms, sign_headers))):
            raise CustodyDenied('BITGET_PROTECTED_CREDENTIAL_BINDING_REQUIRED')
        self._subaccount_uid = subaccount_uid
        self._subject_digest = subject_digest
        self._credential_scopes = snapshot_credential_pair(main_scope, trading_scope)
        self._binding = binding_for_egress
        self._clock_ms = clock_ms
        self._sign_headers = sign_headers

    def headers_for(self, request, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request = snapshot_public_json(request)
            uid = self._subaccount_uid
            payload = {'subAccountUid': uid}
            if (not permission_request(request, payload, subaccount_uid=uid)
                    or request.get('subject_digest') != self._subject_digest
                    or authorize() is not True):
                raise ValueError()
            main_scope, trading_scope, timestamp = self._binding(snapshot_public_json(request))
            if snapshot_credential_pair(main_scope, trading_scope) != self._credential_scopes:
                raise ValueError()
            main_scope, trading_scope = self._credential_scopes
            scope, message = permission_authentication_input(
                request, payload, subaccount_uid=uid, timestamp_ms=timestamp,
                now_ms=self._clock_ms(), main_scope=main_scope, trading_scope=trading_scope,
            )

            def current():
                now = self._clock_ms()
                return (type(now) is int and 0 <= now - timestamp < 5000
                        and authorize() is True)

            if not current():
                raise ValueError()
            headers = snapshot_bitget_authentication_headers(
                self._sign_headers(scope, message, authorize=current), timestamp_ms=timestamp,
            )
            if not current():
                raise ValueError()
            return headers
        except Exception:
            raise CustodyDenied('BITGET_PROTECTED_CREDENTIAL_BINDING_REQUIRED') from None


def verifies_spot_key(reply, *, subaccount_uid, key_sha256, expected_egress_ips):
    """Check the exact enrolled key in a bounded main-account listing.

    The caller must establish response authenticity and freshness. The response
    contains account identifiers and stays inside the protected runtime.
    """
    if type(reply) is not bytes or not 0 < len(reply) <= RESPONSE_LIMIT:
        return False
    try:
        return _matches_parsed_listing(strict_json(reply.decode('utf-8')),
                                       subaccount_uid=subaccount_uid, key_sha256=key_sha256,
                                       expected_egress_ips=expected_egress_ips)
    except (ValueError, RuntimeError):
        return False


def project_permission_response(request, response, *, subaccount_uid, key_sha256, subject_digest,
                                expected_egress_ips):
    """Project only a verified status from the protected HTTPS JSON decoder."""
    try:
        request = snapshot_public_json(request)
        if (type(subject_digest) is not str or _DIGEST.fullmatch(subject_digest) is None
                or not permission_request(request, {'subAccountUid': subaccount_uid},
                                          subaccount_uid=subaccount_uid)
                or request.get('subject_digest') != subject_digest
                or not _matches_parsed_listing(response, subaccount_uid=subaccount_uid,
                                               key_sha256=key_sha256, expected_egress_ips=expected_egress_ips)):
            raise ValueError()
        return {'verified': True}
    except (ValueError, RuntimeError):
        raise CustodyDenied('BITGET_PERMISSION_EVIDENCE_REQUIRED') from None


def _literal_ip_set(values, container_type):
    if type(values) is not container_type or not 1 <= len(values) <= 30:
        raise ValueError()
    addresses = set()
    for value in values:
        if type(value) is not str or len(value) > 45 or '%' in value:
            raise ValueError()
        addresses.add(ip_address(value))
    if len(addresses) != len(values):
        raise ValueError()
    return addresses


def _matches_parsed_listing(response, *, subaccount_uid, key_sha256, expected_egress_ips):
    if (type(subaccount_uid) is not str or _SUBACCOUNT_UID.fullmatch(subaccount_uid) is None
            or type(key_sha256) is not str or _DIGEST.fullmatch(key_sha256) is None):
        return False
    try:
        expected = _literal_ip_set(expected_egress_ips, tuple)
        if (type(response) is not dict or any(type(field) is not str for field in response)
                or type(response.get('code')) is not str or response['code'] != '00000'):
            return False
        records = response.get('data')
        if type(records) is not list or not 1 <= len(records) <= 100:
            return False
        matched = False
        for record in records:
            if (type(record) is not dict or any(type(field) is not str for field in record)
                    or type(record.get('subAccountUid')) is not str or record['subAccountUid'] != subaccount_uid):
                return False
            key = record.get('subAccountApiKey')
            if type(key) is not str or re.fullmatch(r'[A-Za-z0-9_-]{1,256}', key) is None:
                return False
            if not compare_digest(sha256(key.encode('ascii')).hexdigest(), key_sha256):
                continue
            permissions = record.get('permList')
            if (matched or type(permissions) is not list or not 1 <= len(permissions) <= 2
                    or any(type(permission) is not str for permission in permissions)
                    or permissions not in (['spot_trade'], ['read', 'spot_trade'], ['spot_trade', 'read'])
                    or _literal_ip_set(record.get('ipList'), list) != expected):
                return False
            matched = True
        return matched
    except (ValueError, RuntimeError):
        return False


class BitgetPermissionComposition:
    """Assemble a single enrolled subaccount candidate for a measured factory."""

    def __init__(self, *, registry, subaccount_uid, key_sha256, subject_digest, main_scope, trading_scope,
                 clock_ms, sign_headers, pins, expected_egress_ips):
        try:
            if any(type(value) is not str or _DIGEST.fullmatch(value) is None
                   for value in (key_sha256, subject_digest)):
                raise ValueError()
            pins = snapshot_public_json(pins)
            if type(pins) is not dict or set(pins) != {'peer_ip', 'certificate_sha256', 'policy_digest'}:
                raise ValueError()
            _literal_ip_set(expected_egress_ips, tuple)
            self._subaccount_uid = subaccount_uid
            self._key_sha256 = key_sha256
            self._subject_digest = subject_digest
            self._policy_digest = pins['policy_digest']
            self._expected_egress_ips = expected_egress_ips
            self.routes = MappingProxyType({ROUTE: candidate_permission_route(**pins)})
            self.credentials = BitgetPermissionCredentials(
                subaccount_uid=subaccount_uid, subject_digest=subject_digest,
                main_scope=main_scope, trading_scope=trading_scope,
                binding_for_egress=getattr(registry, 'binding_for_egress', None),
                clock_ms=clock_ms, sign_headers=sign_headers,
            )
            self.handlers = MappingProxyType({
                'bitget': BitgetPermissionHandler(registry=registry, subaccount_uid=subaccount_uid,
                                                 subject_digest=subject_digest),
            })
        except Exception:
            raise CustodyDenied('BITGET_PERMISSION_COMPOSITION_REQUIRED') from None

    def validate_request(self, request, payload):
        try:
            request = snapshot_public_json(request)
            return (permission_request(request, payload, subaccount_uid=self._subaccount_uid)
                    and request.get('subject_digest') == self._subject_digest
                    and request.get('policy_digest') == self._policy_digest)
        except (ValueError, RuntimeError):
            return False

    def validate_response(self, request, response):
        if not self.validate_request(request, {'subAccountUid': self._subaccount_uid}):
            raise CustodyDenied('BITGET_PERMISSION_EVIDENCE_REQUIRED')
        return project_permission_response(
            request, response, subaccount_uid=self._subaccount_uid,
            key_sha256=self._key_sha256, subject_digest=self._subject_digest,
            expected_egress_ips=self._expected_egress_ips,
        )

    def build_broker(self, *, authority, context, route_authority, disclosure, inspection):
        if any(port is None for port in (authority, disclosure, inspection)):
            raise CustodyDenied('BITGET_PERMISSION_COMPOSITION_REQUIRED')
        return protected_egress_broker(
            authority=authority, routes=dict(self.routes), context=context,
            route_authority=route_authority, validate_request=self.validate_request,
            validate_response=self.validate_response, credentials=self.credentials,
            disclosure=disclosure, inspection=inspection,
        )
