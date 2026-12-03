"""Fixed-peer Uniswap quote composition; no default pins, root or network authority.

Only a reviewed protected deployment may install this. No signing, /swap, /order,
provider URL input, public credential RPC or production activation is supplied.
"""
import re
from decimal import Decimal
from .common import CustodyDenied, canonical, digest, hex_digest, strict_json
from .https_egress import HttpsRoute, protected_egress_broker
from .uniswap_credentials import ProtectedUniswapQuoteCredentials, ORIGIN, PURPOSE

ROUTE = 'uniswap-quotes'
PATH = '/v1/quote'
FIELDS = {'type', 'tokenInChainId', 'tokenOutChainId', 'tokenIn', 'tokenOut',
          'amount', 'swapper', 'slippageTolerance', 'protocols'}


def _amount(value):
    return (type(value) is str and re.fullmatch(r'[1-9][0-9]{0,77}', value)
            and int(value) < 2**256)


def _address(value):
    return type(value) is str and re.fullmatch(r'0x[0-9a-fA-F]{40}', value)


class UniswapQuotePolicy:
    def __init__(self, payload):
        try:
            if (type(payload) is not dict or set(payload) != FIELDS
                    or payload['type'] != 'EXACT_INPUT'
                    or type(payload['tokenInChainId']) is not int
                    or payload['tokenInChainId'] not in (1, 10, 56, 137, 8453, 42161)
                    or type(payload['tokenOutChainId']) is not int
                    or payload['tokenOutChainId'] != payload['tokenInChainId']
                    or not all(_address(payload[k]) for k in ('tokenIn', 'tokenOut', 'swapper'))
                    or payload['tokenIn'].lower() == payload['tokenOut'].lower()
                    or not _amount(payload['amount']) or payload['protocols'] != ['V3']
                    or type(payload['slippageTolerance']) not in (int, float)
                    or not Decimal('0.01') <= Decimal(str(payload['slippageTolerance'])) <= 1
                    or Decimal(str(payload['slippageTolerance'])) * 100 % 1 != 0):
                raise ValueError()
            self._wire = canonical(payload)
        except Exception:
            raise CustodyDenied('PROTECTED_UNISWAP_INTENT_REJECTED') from None

    def _request(self, request):
        return (type(request) is dict and request.get('protocol') == 'imortal-egress-request-v1'
                and request.get('route') == ROUTE and request.get('origin') == ORIGIN
                and request.get('method') == 'POST' and request.get('path') == PATH
                and request.get('classification') == 'private-user'
                and request.get('payload_digest') == digest(strict_json(self._wire)))

    def validate_request(self, request, payload):
        try:
            return self._request(request) and canonical(payload) == self._wire
        except Exception:
            return False

    def validate_response(self, request, result):
        try:
            if not self._request(request) or type(result) is not dict or result.get('routing') != 'CLASSIC':
                raise ValueError()
            payload = strict_json(self._wire)
            quote = result['quote']; source = quote['input']; output = quote['output']
            chain_id = payload['tokenInChainId']
            keys = ('chainId', 'tokenInChainId', 'tokenOutChainId')
            for record, fields in ((result, keys), (quote, keys),
                                   (source, ('chainId',)), (output, ('chainId',))):
                if type(record) is not dict or any(
                    field in record and (type(record[field]) is not int or record[field] != chain_id)
                    for field in fields
                ):
                    raise ValueError()
            if (not _address(source['token']) or not _address(output['token'])
                    or source['token'].lower() != payload['tokenIn'].lower()
                    or output['token'].lower() != payload['tokenOut'].lower()
                    or source['amount'] != payload['amount'] or not _amount(output['amount'])):
                raise ValueError()
            # No arbitrary provider identifiers, text, errors, permits or calldata.
            return dict(chainId=payload['tokenInChainId'], tokenIn=payload['tokenIn'],
                        tokenOut=payload['tokenOut'], amountIn=payload['amount'],
                        amountOut=output['amount'], indicativeOnly=True,
                        executionAuthorized=False)
        except Exception:
            raise CustodyDenied('PROTECTED_UNISWAP_RESPONSE_REJECTED') from None


class UniswapQuoteHeaders:
    def __init__(self, *, credentials, credential_ref):
        if not isinstance(credentials, ProtectedUniswapQuoteCredentials):
            raise CustodyDenied('PROTECTED_QUOTE_CREDENTIAL_PROVIDER_REQUIRED')
        hex_digest(credential_ref)
        self._credentials, self._ref = credentials, credential_ref
        self._release = credentials.release_quote_api_key

    def headers_for(self, request, *, authorize):
        key = None
        try:
            if (not callable(authorize) or self._credentials.release_quote_api_key != self._release
                    or type(request) is not dict or request.get('route') != ROUTE
                    or request.get('origin') != ORIGIN or request.get('path') != PATH
                    or request.get('method') != 'POST'
                    or request.get('classification') != 'private-user'):
                raise ValueError()
            if authorize() is not True:
                raise ValueError()
            key = self._release(credential_ref=self._ref, origin=ORIGIN,
                                purpose=PURPOSE, authorize=authorize)
            if (type(key) is not bytearray or not 1 <= len(key) <= 4096
                    or any(c < 33 or c > 126 for c in key)
                    or authorize() is not True
                    or self._credentials.release_quote_api_key != self._release):
                raise ValueError()
            return {'x-api-key': key.decode('ascii')}
        except Exception:
            raise CustodyDenied('PROTECTED_UNISWAP_HEADER_DENIED') from None
        finally:
            if type(key) is bytearray:
                key[:] = b'\0' * len(key)


def compose_uniswap_quotes(*, payload, credentials, credential_ref, peer_ip,
                           certificate_sha256, policy_digest, authority, context,
                           route_authority, disclosure, inspection=None):
    if disclosure is None:
        raise CustodyDenied('PRIVATE_QUOTE_DISCLOSURE_REQUIRED')
    policy = UniswapQuotePolicy(payload)
    route = HttpsRoute(origin=ORIGIN, peer_ip=peer_ip,
                       certificate_sha256=certificate_sha256, policy_digest=policy_digest,
                       operations=frozenset({('POST', PATH)}),
                       classifications=frozenset({'private-user'}),
                       credential_headers=frozenset({'x-api-key'}),inspection_kind='dex')
    return protected_egress_broker(authority=authority, routes={ROUTE: route},
        context=context, route_authority=route_authority,
        validate_request=policy.validate_request, validate_response=policy.validate_response,
        credentials=UniswapQuoteHeaders(credentials=credentials, credential_ref=credential_ref),
        disclosure=disclosure, inspection=inspection, timeout=15, max_connections=4)
