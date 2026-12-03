"""I_Mortal direct fixed-peer JSON HTTPS transport for ProtectedEgressBroker.

No DNS, proxy, redirect, retry, caller headers or arbitrary URL. The protected
composition supplies current public IP/certificate pins and response validation.
This does not sandbox other networking or establish TEE identity by itself.
"""
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit, urlencode, quote

from .common import CustodyDenied, canonical, digest, hex_digest, strict_json, snapshot_public_json, snapshot_inspection_json
from .treasury_jit import require_accepted_treasury_jit_signing


@dataclass(frozen=True)
class HttpsRoute:
    origin: str
    peer_ip: str
    certificate_sha256: str
    policy_digest: str
    operations: frozenset
    classifications: frozenset = frozenset({'public-market'})
    credential_headers: frozenset = frozenset()
    query_fields: frozenset = frozenset()
    response_limit: int = 262144
    request_encoding: str = 'json'
    query_auth: str = 'none'
    body_auth: str = 'none'
    inspection_kind: str | None = None

    def __post_init__(self):
        try:
            if type(self.origin) is not str or type(self.peer_ip) is not str:raise ValueError()
            u = urlsplit(self.origin)
            if (u.scheme != 'https' or not u.hostname or u.username or u.password
                    or u.query or u.fragment or u.path or u.port not in (None, 443)
                    or self.origin != 'https://' + u.hostname
                    or not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*', u.hostname)):
                raise ValueError()
            # Public literals only. Hostname verification still uses the origin.
            ip = ipaddress.ip_address(self.peer_ip)
            if (not ip.is_global or ip.is_multicast or ip.is_unspecified or ip.is_reserved
                    or ip.is_loopback or ip.is_link_local or '%' in self.peer_ip):
                raise ValueError()
            # I_Mortal: never admit translation/tunnel aliases as fixed public
            # peers. is_global alone does not exclude NAT64 metadata aliases.
            if isinstance(ip, ipaddress.IPv6Address) and (
                    ip.is_site_local or ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None
                    or ip in ipaddress.ip_network('64:ff9b::/96')
                    or ip in ipaddress.ip_network('64:ff9b:1::/48')):
                raise ValueError()
            hex_digest(self.certificate_sha256)
            hex_digest(self.policy_digest)
            from .connection_inspection import KINDS
            if self.inspection_kind is not None and self.inspection_kind not in KINDS:raise ValueError()
            if (type(self.operations) is not frozenset or not self.operations
                    or len(self.operations)>128
                    or type(self.classifications) is not frozenset or not self.classifications
                    or not self.classifications <= {'public-market', 'private-user'}
                    or type(self.credential_headers) is not frozenset
                    or len(self.credential_headers)>16
                    or type(self.query_fields) is not frozenset
                    or len(self.query_fields)>32
                    or type(self.response_limit) is not int
                    or not 1 <= self.response_limit <= 262144
                    or self.request_encoding not in ('json', 'form')
                    or self.request_encoding == 'form' and any(m != 'POST' for m, _ in self.operations)):
                raise ValueError()
            if self.query_auth != 'none' and not (
                    self.query_auth == 'binance-permissions-hmac-v1'
                    and self.origin == 'https://api.binance.com'
                    and self.operations == frozenset({('GET', '/sapi/v1/account/apiRestrictions')})
                    and self.classifications == frozenset({'private-user'})
                    and self.credential_headers == frozenset({'x-mbx-apikey'})
                    and self.query_fields == frozenset({'timestamp', 'recvWindow'})
                    and self.request_encoding == 'json'):
                raise ValueError()
            if self.body_auth != 'none' and not (
                    self.body_auth == 'lbank-permissions-hmac-v1'
                    and self.origin == 'https://api.lbank.info'
                    and self.operations == frozenset({('POST', '/v2/supplement/api_Restrictions.do')})
                    and self.classifications == frozenset({'private-user'})
                    and self.credential_headers == frozenset({'timestamp', 'signature_method', 'echostr'})
                    and self.query_fields == frozenset() and self.query_auth == 'none'
                    and self.request_encoding == 'form'):
                raise ValueError()
            for method, path in self.operations:
                if (method not in ('GET', 'POST', 'DELETE') or not isinstance(path, str)
                        or not (re.fullmatch(r'/[A-Za-z0-9/_-]*', path)
                                or self.body_auth == 'lbank-permissions-hmac-v1'
                                and path == '/v2/supplement/api_Restrictions.do')):
                    raise ValueError()
            for name in self.credential_headers:
                if (not isinstance(name, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', name)
                        or name in {'host', 'connection', 'content-length', 'content-type',
                                    'transfer-encoding', 'accept-encoding', 'proxy-authorization',
                                    'trailer', 'upgrade', 'expect', 'te', 'cookie'}):
                    raise ValueError()
            for name in self.query_fields:
                if (not isinstance(name,str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,63}',name)
                        or name.lower() in {'api_key','apikey','secret','password','authorization','access_token'}):
                    raise ValueError()
        except Exception:
            raise CustodyDenied('INVALID_FIXED_HTTPS_ROUTE') from None

    def binding_digest(self):
        profile = {} if self.query_auth == 'none' else {'query_auth': self.query_auth}
        if self.inspection_kind is not None:profile['inspection_kind']=self.inspection_kind
        if self.body_auth != 'none': profile['body_auth'] = self.body_auth
        return digest({**profile, 'protocol':'imortal-fixed-https-route-v1','origin':self.origin,
                       'peer_ip':self.peer_ip,'certificate_sha256':self.certificate_sha256,
                       'policy_digest':self.policy_digest,'operations':sorted(self.operations),
                       'classifications':sorted(self.classifications),
                       'credential_headers':sorted(self.credential_headers),
                       'query_fields':sorted(self.query_fields),'response_limit':self.response_limit,
                       'request_encoding':self.request_encoding})


class PinnedHttpsJsonTransport:
    def __init__(self, *, routes, context, route_authority, validate_request, validate_response, credentials=None,
                 timeout=10, max_connections=8):
        try:
            if (not isinstance(context, ssl.SSLContext) or not context.check_hostname
                    or context.verify_mode != ssl.CERT_REQUIRED
                    or context.minimum_version < ssl.TLSVersion.TLSv1_3
                    or not callable(validate_response)
                    or not callable(validate_request)
                    or not callable(route_authority)
                    or type(routes) is not dict or not 1<=len(routes)<=128
                    or any(type(k) is not str or type(v) is not HttpsRoute
                           for k, v in routes.items())
                    or type(timeout) not in (int, float) or not 0 < timeout <= 30
                    or type(max_connections) is not int or not 1 <= max_connections <= 32):
                raise ValueError()
            if any(r.credential_headers for r in routes.values()) and credentials is None:
                raise ValueError()
        except Exception:
            raise CustodyDenied('STRICT_HTTPS_COMPOSITION_REQUIRED') from None
        self.routes = dict(routes)
        self.context = context
        self.validate = validate_response
        self.validate_request = validate_request
        self.route_authority = route_authority
        self.credentials = credentials
        self.timeout = timeout
        self.slots = threading.BoundedSemaphore(max_connections)

    def _scope(self, request, payload):
        try:
            request=snapshot_public_json(request);payload=snapshot_inspection_json(payload)
            route = self.routes[request['route']]
            expected = {'protocol': 'imortal-egress-request-v1',
                        'route': request['route'], 'origin': route.origin,
                        'method': request['method'], 'path': request['path'],
                        'payload_digest': digest(payload),
                        'classification': request['classification'],
                        'subject_digest': hex_digest(request['subject_digest']),
                        'policy_digest': route.policy_digest}
            if (request != expected or request['classification'] not in route.classifications
                    or (request['method'], request['path']) not in route.operations):
                raise ValueError()
            wire = canonical(payload)
            if len(wire) > 16384 or self.validate_request(snapshot_public_json(request),snapshot_inspection_json(payload)) is not True:
                raise ValueError()
            if route.body_auth == 'lbank-permissions-hmac-v1' and (
                    type(payload) is not dict or set(payload) != {'timestamp'}
                    or type(payload['timestamp']) is not str
                    or re.fullmatch(r'[1-9][0-9]{0,19}', payload['timestamp']) is None):
                raise ValueError()
            if route.request_encoding == 'form':
                if (type(payload) is not dict or not payload or len(payload)>32
                        or any(not isinstance(k,str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,63}',k)
                               or not isinstance(v,str) or len(v)>16384
                               or any(ord(c)<32 or ord(c)==127 for c in v) for k,v in payload.items())):
                    raise ValueError()
                wire=urlencode(sorted(payload.items()),quote_via=quote).encode('ascii')
                if len(wire)>16384:raise ValueError()
            target=request['path']
            if request['method']=='GET':
                if (type(payload)is not dict or not set(payload)<=route.query_fields
                        or any(not isinstance(v,str) or len(v)>4096 or any(ord(c)<32 for c in v) for v in payload.values())):
                    raise ValueError()
                if route.query_auth != 'none' and (
                        set(payload) != {'timestamp', 'recvWindow'}
                        or payload['recvWindow'] != '5000'
                        or re.fullmatch(r'[1-9][0-9]{0,19}', payload['timestamp']) is None):
                    raise ValueError()
                query=urlencode(sorted(payload.items()),quote_via=quote)
                target+=('?' + query) if query else ''
                wire=None
            if len(target)>16384:raise ValueError()
            return route, wire, target
        except Exception:
            raise CustodyDenied('EGRESS_SCOPE_DENIED') from None

    def exchange(self, request, payload, *, authorize):
        # Own copies prevent mutation during slow identity/credential checks.
        request, payload = snapshot_public_json(request), snapshot_inspection_json(payload)
        route, wire, target = self._scope(request, payload)
        if route.credential_headers:
            require_accepted_treasury_jit_signing()
        if not callable(authorize):
            raise CustodyDenied('EGRESS_UNAVAILABLE')
        sockets = []
        timer = None
        connection = None
        try:
            expired = threading.Event()
            cleanup_failed = threading.Event()
            deadline = time.monotonic() + self.timeout
        except Exception:
            raise CustodyDenied('EGRESS_UNAVAILABLE') from None
        if not self.slots.acquire(blocking=False):
            raise CustodyDenied('EGRESS_UNAVAILABLE')

        def stop():
            expired.set()
            for sock in tuple(sockets):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                except Exception:
                    cleanup_failed.set()
                try:
                    sock.close()
                except Exception:
                    cleanup_failed.set()

        def current():
            if (expired.is_set() or time.monotonic() >= deadline
                    or self.route_authority(request['route'],route.binding_digest(),route.policy_digest) is not True
                    or authorize() is not True):
                raise ValueError()
            if expired.is_set() or time.monotonic()>=deadline:
                raise ValueError()
            return True

        try:
            current()
            if (not self.context.check_hostname or self.context.verify_mode != ssl.CERT_REQUIRED
                    or self.context.minimum_version < ssl.TLSVersion.TLSv1_3):
                raise ValueError()
            host = urlsplit(route.origin).hostname
            family = socket.AF_INET6 if ':' in route.peer_ip else socket.AF_INET
            raw = socket.socket(family, socket.SOCK_STREAM)
            sockets.append(raw)
            raw.settimeout(self.timeout)
            timer = threading.Timer(self.timeout, stop)
            timer.daemon = True
            timer.start()
            # Numeric socket address, not a hostname: there is no DNS re-resolution.
            raw.connect((route.peer_ip, 443))
            current()
            tls = self.context.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False)
            sockets.append(tls)
            current()
            tls.do_handshake()
            if (tls.version() != 'TLSv1.3'
                    or hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() != route.certificate_sha256
                    or tls.selected_alpn_protocol() not in (None, 'http/1.1')):
                raise ValueError()
            headers = {'Content-Type': ('application/x-www-form-urlencoded' if route.request_encoding == 'form' else 'application/json'), 'Accept': 'application/json',
                       'Accept-Encoding': 'identity', 'Connection': 'close'}
            current()
            if route.credential_headers:
                if route.body_auth == 'lbank-permissions-hmac-v1':
                    auth = self.credentials.signed_form_for(snapshot_public_json(request), snapshot_inspection_json(payload), authorize=current)
                    if (type(auth) is not dict or set(auth) != {'headers', 'form'}
                            or type(auth['form']) is not dict or set(auth['form']) != {'api_key', 'sign'}
                            or type(auth['form']['api_key']) is not str
                            or re.fullmatch(r'[A-Za-z0-9_-]{16,256}', auth['form']['api_key']) is None
                            or type(auth['form']['sign']) is not str
                            or re.fullmatch(r'[0-9a-f]{64}', auth['form']['sign']) is None):
                        raise ValueError()
                    secret_headers = auth['headers']
                    if (type(secret_headers) is not dict
                            or secret_headers.get('timestamp') != payload['timestamp']
                            or secret_headers.get('signature_method') != 'HmacSHA256'
                            or type(secret_headers.get('echostr')) is not str
                            or re.fullmatch(r'[A-Za-z0-9]{30,40}', secret_headers['echostr']) is None):
                        raise ValueError()
                    wire = urlencode(sorted(auth['form'].items()), quote_via=quote).encode('ascii')
                elif route.query_auth == 'binance-permissions-hmac-v1':
                    auth = self.credentials.signed_query_for(snapshot_public_json(request), snapshot_inspection_json(payload), authorize=current)
                    if (type(auth) is not dict or set(auth) != {'headers', 'signature'}
                            or type(auth['signature']) is not str
                            or re.fullmatch(r'[0-9a-f]{64}', auth['signature']) is None):
                        raise ValueError()
                    secret_headers = auth['headers']
                    target += '&signature=' + auth['signature']
                    if len(target) > 16384:
                        raise ValueError()
                else:
                    secret_headers = self.credentials.headers_for(snapshot_public_json(request), authorize=current)
                if (type(secret_headers) is not dict or set(secret_headers) != route.credential_headers
                        or any(not isinstance(v, str) or not v.strip() or not 1 <= len(v) <= 4096
                               or any(ord(c) < 33 or ord(c) > 126 for c in v.replace(' ', ''))
                               or '\r' in v or '\n' in v for v in secret_headers.values())):
                    raise ValueError()
                if sum(len(k)+len(v)+4 for k,v in secret_headers.items())>16384:
                    raise ValueError()
                headers.update(secret_headers)
            connection = http.client.HTTPConnection(host, 443, timeout=self.timeout)
            connection.auto_open = 0  # Never reconnect after a write failure.
            connection.sock = tls
            current()  # Last root/session/expiry check before any HTTP bytes.
            connection.request(request['method'], target, body=wire, headers=headers)
            response = connection.getresponse()
            current()
            # No redirect, retry, compression, ambiguous length or chunk decoding.
            lengths = response.headers.get_all('Content-Length', [])
            types = response.headers.get_all('Content-Type', [])
            if (response.status != 200 or len(lengths) != 1 or not lengths[0].isascii()
                    or not lengths[0].isdecimal() or len(types) != 1
                    or types[0].lower() not in ('application/json', 'application/json; charset=utf-8')
                    or response.headers.get('Transfer-Encoding') is not None
                    or response.headers.get('Content-Encoding') is not None):
                raise ValueError()
            length = int(lengths[0])
            if not 0 < length <= route.response_limit:
                raise ValueError()
            data = response.read(length + 1)
            if len(data) != length:
                raise ValueError()
            current()
            result = strict_json(data)
            # Each provider must validate/project its schema; raw credential echoes
            # or remote commands must not become trusted native instructions.
            result = snapshot_inspection_json(self.validate(snapshot_public_json(request), result))
            if len(canonical(result)) > route.response_limit:
                raise ValueError()
            current()
            return result
        except Exception:
            raise CustodyDenied('EGRESS_TRANSPORT_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            if timer is not None:
                try:timer.cancel()
                except Exception:cleanup_failed.set()
            if connection is not None:
                try:connection.close()
                except Exception:cleanup_failed.set()
            try:
                stop()
            except Exception:cleanup_failed.set()
            try:self.slots.release()
            except Exception:cleanup_failed.set()
            if cleanup_failed.is_set():
                raise CustodyDenied('EGRESS_TRANSPORT_UNCERTAIN_DO_NOT_RETRY') from None


def protected_egress_broker(*, authority, routes, context, route_authority,
                           validate_request, validate_response, credentials=None,
                           disclosure=None, inspection=None, timeout=10, max_connections=8):
    """One protected composition: broker/transport derive the SAME route scope.

    Not a web endpoint or service discovery mechanism. Current route authority,
    root, scoped credentials and disclosure policy must come from the protected
    native host; operator JSON alone cannot implement those dependencies.
    """
    from .egress import ProtectedEgressBroker
    if authority is None:
        raise CustodyDenied('ROOT_EGRESS_AUTHORITY_REQUIRED')
    transport = PinnedHttpsJsonTransport(routes=routes,context=context,
        route_authority=route_authority,validate_request=validate_request,
        validate_response=validate_response,credentials=credentials,
        timeout=timeout,max_connections=max_connections)
    policies={name:{'origin':r.origin,'operations':r.operations,
                    'classifications':r.classifications,'policy_digest':r.policy_digest,
                    'inspection_kind':r.inspection_kind}
              for name,r in routes.items()}
    return ProtectedEgressBroker(authority=authority,routes=policies,
                                 transport=transport,disclosure=disclosure,inspection=inspection)
