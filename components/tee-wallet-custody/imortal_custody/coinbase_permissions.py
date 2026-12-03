"""Read-only Coinbase permission adapter; requires protected production composition.

Only public signer references come from the current registry. Anchored records
are not decrypted by this adapter, including for legacy/migration requests.
The records constructor parameter is retained for composition compatibility.
This module neither enrolls accounts
nor places orders. Official protocol: https://docs.cdp.coinbase.com/coinbase-app/authentication-authorization/api-key-authentication
Permission schema: https://docs.cdp.coinbase.com/api-reference/advanced-trade-api/rest-api/data-api/get-api-key-permissions
"""
from copy import deepcopy
import base64
import secrets
import hashlib
import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
import re
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, digest, canonical, hex_digest,snapshot_public_json, snapshot_inspection_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .https_egress import HttpsRoute

ROUTE = 'coinbase-key-permissions'
ORIGIN = 'https://api.coinbase.com'
PATH = '/api/v3/brokerage/key_permissions'
WINDOW = 5000
_PORTFOLIO_TYPES = frozenset({'DEFAULT', 'CONSUMER'})
_PORTFOLIO_ID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')


def _portfolio_matches_profile(portfolio_id, portfolio_type):
    return (type(portfolio_id) is str and _PORTFOLIO_ID.fullmatch(portfolio_id) is not None
            and portfolio_id != '00000000-0000-0000-0000-000000000000'
            and type(portfolio_type) is str and portfolio_type in _PORTFOLIO_TYPES)


def trade_only(response):
    try:response=snapshot_public_json(response)
    except Exception:return False
    return (type(response) is dict
            and response.get('can_view') is True and response.get('can_trade') is True
            and response.get('can_transfer') is False
            and _portfolio_matches_profile(response.get('portfolio_uuid'), response.get('portfolio_type'))
            and not any(k in response for k in ('error', 'code', 'message', 'details'))
            and all(not k.startswith('can_') or k in ('can_view', 'can_trade', 'can_transfer')
                    or v is False for k, v in response.items()))


def _b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def candidate_permission_route(*, peer_ip, certificate_sha256, policy_digest):
    return HttpsRoute(origin=ORIGIN, peer_ip=peer_ip,
                      certificate_sha256=certificate_sha256, policy_digest=policy_digest,
                      operations=frozenset({('GET', PATH)}),
                      classifications=frozenset({'private-user'}),
                      credential_headers=frozenset({'authorization'}),
                      response_limit=32768)


def permission_request(request, payload):
    try:request,payload=snapshot_public_json([request,payload])
    except Exception:return False
    return (type(request) is dict and request.get('protocol') == 'imortal-egress-request-v1'
            and request.get('route') == ROUTE and request.get('origin') == ORIGIN
            and request.get('method') == 'GET' and request.get('path') == PATH
            and request.get('classification') == 'private-user'
            and type(payload) is dict and payload == {}
            and request.get('payload_digest') == digest(payload))


class ProtectedCoinbaseSigner:
    """Public-only adapter to an independently enrolled signing service.

    No private-key loading, key generation, credential discovery or software
    fallback. Deployment must supply the protected provider and current authority;
    callback presence alone is not hardware/TEE acceptance.
    """
    def __init__(self, *, key_ref, key_name, public_key_der, sign_digest, current):
        try:
            hex_digest(key_ref)
            if type(key_name) is not str or re.fullmatch(r'organizations/[A-Za-z0-9_-]{1,128}/apiKeys/[A-Za-z0-9_-]{1,128}',key_name) is None:raise ValueError()
            if type(public_key_der) is not bytes or not 1<=len(public_key_der)<=256:raise ValueError()
            key=serialization.load_der_public_key(public_key_der)
            if not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1):raise ValueError()
            if key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=public_key_der:raise ValueError()
            if not callable(sign_digest) or not callable(current):raise ValueError()
            self.key_ref,self.key_name,self.public_key_der=key_ref,key_name,public_key_der
            self.provider,self.current=sign_digest,current
            self._configuration=(key_ref,key_name,public_key_der,sign_digest,current)
        except Exception:raise CustodyDenied('COINBASE_PROTECTED_SIGNER_REQUIRED') from None

    def _profile(self):
        if (self.key_ref,self.key_name,self.public_key_der,self.provider,self.current)!=self._configuration:raise ValueError()

    def sign(self, credential, signing_input, request, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            self._profile()
            if type(credential) is not dict or set(credential)!={'protocol','key_name','key_ref','public_key_sha256'}:raise ValueError()
            if credential!={'protocol':'imortal-coinbase-protected-reference-v2','key_name':self.key_name,'key_ref':self.key_ref,'public_key_sha256':hashlib.sha256(self.public_key_der).hexdigest()}:raise ValueError()
            if type(signing_input) is not bytes or not 1<=len(signing_input)<=2048:raise ValueError()
            request=deepcopy(request)
            if not permission_request(request,{}):raise ValueError()
            parts=signing_input.decode('ascii').split('.')
            if len(parts)!=2:raise ValueError()
            decoded=[base64.b64decode(p+'='*(-len(p)%4),altchars=b'-_',validate=True) for p in parts]
            header,claims=[json.loads(p) for p in decoded]
            if any(_b64(canonical(v))!=p for v,p in zip((header,claims),parts)):raise ValueError()
            if type(header) is not dict or set(header)!={'alg','typ','kid','nonce'} or header['alg']!='ES256' or header['typ']!='JWT' or header['kid']!=self.key_name or type(header['nonce']) is not str or re.fullmatch('[0-9a-f]{64}',header['nonce']) is None:raise ValueError()
            if type(claims) is not dict or set(claims)!={'sub','iss','nbf','exp','uri'} or claims['sub']!=self.key_name or claims['iss']!='cdp' or type(claims['nbf']) is not int or claims['nbf']<0 or type(claims['exp']) is not int or claims['exp']!=claims['nbf']+120 or claims['uri']!='GET api.coinbase.com'+PATH:raise ValueError()
            operation={'protocol':'imortal-coinbase-protected-jwt-sign-v1','key_ref':self.key_ref,'key_name':self.key_name,'request_digest':digest(request),'signing_input_sha256':hashlib.sha256(signing_input).hexdigest(),'issued_at':claims['nbf'],'expires_at':claims['exp']}
            def check():
                self._profile()
                if authorize() is not True or self.current(deepcopy(operation)) is not True or authorize() is not True:raise ValueError()
                self._profile()
            check()
            raw=self.provider(deepcopy(operation))
            check()
            if type(raw) is not bytes or not 8<=len(raw)<=72:raise ValueError()
            r,s=utils.decode_dss_signature(raw)
            if utils.encode_dss_signature(r,s)!=raw:raise ValueError()
            key=serialization.load_der_public_key(self.public_key_der)
            key.verify(raw,signing_input,ec.ECDSA(hashes.SHA256()))
            check()
            return r.to_bytes(32,'big')+s.to_bytes(32,'big')
        except Exception:raise CustodyDenied('COINBASE_PROTECTED_SIGNATURE_DENIED') from None


class CoinbasePermissionCredentials:
    def __init__(self, *, records, registry, clock_ms, signer=None):
        if (not isinstance(records, AnchoredPrivateRecordRepository)
                or not callable(getattr(registry, 'binding_for_egress', None))
                or not callable(getattr(registry, 'is_current', None)) or not callable(clock_ms)
                or type(signer) is not ProtectedCoinbaseSigner):
            raise CustodyDenied('COINBASE_PROTECTED_CREDENTIALS_REQUIRED')
        self.records, self.registry, self.clock_ms = records, registry, clock_ms
        self.signer=signer
        self._signer=signer

    def headers_for(self, request, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request = snapshot_public_json(request)
            def current():
                if (authorize() is not True or self.registry.is_current(deepcopy(request)) is not True
                        or authorize() is not True):
                    raise ValueError()
            current()
            binding = deepcopy(self.registry.binding_for_egress(deepcopy(request)))
            current()
            if (type(binding) is not dict
                    or set(binding) != {'credential_scope', 'payload', 'timestamp_ms','signer_reference'}
                    or not permission_request(request, binding['payload'])
                    or binding['credential_scope'].purpose != 'connection'):
                raise ValueError()
            timestamp = binding['timestamp_ms']
            def fresh():
                now = self.clock_ms()
                if (type(timestamp) is not int or timestamp <= 0 or type(now) is not int
                        or not 0 <= now - timestamp < WINDOW):
                    raise ValueError()
            fresh()
            # Public registry reference only. Never decrypt legacy PEM records,
            # including on a rejected/migration request.
            credential = deepcopy(binding['signer_reference'])
            current(); fresh()
            if (type(credential) is not dict
                    or set(credential) != {'protocol', 'key_name', 'key_ref', 'public_key_sha256'}
                    or credential['protocol'] != 'imortal-coinbase-protected-reference-v2'
                    or type(credential['key_name']) is not str
                    or re.fullmatch(r'organizations/[A-Za-z0-9_-]{1,128}/apiKeys/[A-Za-z0-9_-]{1,128}', credential['key_name']) is None
                    or self.signer is not self._signer):
                raise ValueError()
            issued = timestamp // 1000
            header = {'alg': 'ES256', 'typ': 'JWT', 'kid': credential['key_name'], 'nonce': secrets.token_hex(32)}
            claims = {'sub': credential['key_name'], 'iss': 'cdp', 'nbf': issued,
                      'exp': issued + 120, 'uri': 'GET api.coinbase.com' + PATH}
            signing_input = (_b64(canonical(header)) + '.' + _b64(canonical(claims))).encode('ascii')
            def authorize_sign():
                current();fresh()
                if self.signer is not self._signer:raise ValueError()
                return True
            signature=self.signer.sign(credential,signing_input,request,authorize=authorize_sign)
            token = signing_input.decode('ascii') + '.' + _b64(signature)
            current(); fresh()
            return {'authorization': 'Bearer ' + token}
        except Exception:
            raise CustodyDenied('COINBASE_CREDENTIAL_RELEASE_DENIED') from None


class CoinbasePermissionHandler:
    def __init__(self, *, registry):
        if not callable(getattr(registry, 'prepare_permission_egress', None)):
            raise CustodyDenied('COINBASE_PERMISSION_POLICY_REQUIRED')
        self.registry = registry

    def _portfolio_for(self, request):
        value = snapshot_public_json(self.registry.permission_portfolio_for(deepcopy(request)))
        if (type(value) is not dict or set(value) != {'portfolio_uuid', 'portfolio_type'}
                or not _portfolio_matches_profile(value['portfolio_uuid'], value['portfolio_type'])):
            raise ValueError()
        return value

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (request['venue_id'] != 'coinbase'
                    or request['action'] not in ('exchange.probe', 'exchange.permissions')
                    or authorize() is not True):
                raise ValueError()
            expected = self._portfolio_for(request) if request['action'] == 'exchange.permissions' else None
            bundle = snapshot_public_json(self.registry.prepare_permission_egress(deepcopy(request), deepcopy(intent)))
            if (type(bundle) is not dict
                    or set(bundle) != {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}
                    or not permission_request(bundle['request'], bundle['payload'])
                    or bundle['request'].get('subject_digest') != request['subject_digest']
                    or authorize() is not True):
                raise ValueError()
            response = snapshot_inspection_json(egress.execute(**bundle, parent_authorize=authorize))
            if (authorize() is not True or type(response) is not dict
                    or type(response.get('can_view')) is not bool
                    or type(response.get('can_trade')) is not bool
                    or type(response.get('can_transfer')) is not bool
                    or any(k in response for k in ('error', 'code', 'message', 'details'))):
                raise ValueError()
            if request['action'] == 'exchange.probe':
                return {'authenticated': True, 'permissionVerificationRequired': True}
            if (not trade_only(response) or any(response[key] != value for key, value in expected.items())
                    or self._portfolio_for(request) != expected or authorize() is not True):
                raise ValueError()
            return {'verified': True}
        except Exception:
            raise CustodyDenied('COINBASE_PERMISSION_VERIFICATION_REQUIRED') from None
