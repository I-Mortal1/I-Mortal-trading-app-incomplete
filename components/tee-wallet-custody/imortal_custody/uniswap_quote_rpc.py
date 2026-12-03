"""Authenticated quote-only handler inside a reviewed protected channel.

No HTTP listener, session issuer, root issuer, signing or credential export.
A real channel authenticator and independent operation registry are mandatory.
"""
from copy import deepcopy
from dataclasses import dataclass
import threading
from .common import CustodyDenied, digest, hex_digest
from .egress import ProtectedEgressBroker
from .uniswap_egress import UniswapQuotePolicy, ROUTE, PATH


class QuoteOperationAuthority:
    """Quote-only nonce binding around the existing single-use root service.

    The protected registry generates a fresh operation nonce, issues the root
    challenge against resource_digest, and obtains the independent root receipt.
    Neither the nonce nor this adapter grants authority without that receipt.
    """
    def __init__(self, *, authority, request, payload, operation_nonce):
        try:
            policy = UniswapQuotePolicy(payload)
            if not policy.validate_request(request, payload):
                raise ValueError()
            hex_digest(operation_nonce)
            hex_digest(request['subject_digest'])
            hex_digest(request['policy_digest'])
            self._request_digest = digest(request)
            self._resource = digest(dict(protocol='imortal-uniswap-quote-operation-v1',
                                         request_digest=self._request_digest,
                                         operation_nonce=operation_nonce))
            self._authority = authority
            self._methods = tuple(getattr(authority, name) for name in
                                  ('consume','revalidate','revalidate_completed','finish'))
            if not all(callable(method) for method in self._methods):
                raise ValueError()
            self._pins = (authority, self._request_digest, self._resource, self._methods)
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_OPERATION_REQUIRED') from None

    def _profile(self):
        if (self._authority is not self._pins[0]
                or (self._request_digest, self._resource, self._methods) != self._pins[1:]
                or tuple(getattr(self._authority, name) for name in
                         ('consume','revalidate','revalidate_completed','finish')) != self._methods):
            raise CustodyDenied('PROTECTED_QUOTE_OPERATION_REQUIRED')

    @property
    def resource_digest(self):
        self._profile()
        return self._resource

    def matches(self, request, payload):
        self._profile()
        return (UniswapQuotePolicy(payload).validate_request(request,payload)
                and digest(request) == self._request_digest)

    def consume(self, challenge, receipt, *, resource_digest):
        self._profile()
        if resource_digest != self._request_digest:
            raise CustodyDenied('PROTECTED_QUOTE_OPERATION_REQUIRED')
        return self._methods[0](challenge,receipt,resource_digest=self._resource)

    def revalidate(self, operation):
        self._profile()
        return self._methods[1](operation)

    def revalidate_completed(self, operation, *, result_digest):
        self._profile()
        return self._methods[2](operation,result_digest=result_digest)

    def finish(self, operation, *, result_digest=None):
        self._profile()
        return self._methods[3](operation,result_digest=result_digest)


@dataclass(frozen=True)
class QuoteOperationPlan:
    broker: ProtectedEgressBroker
    request: dict
    challenge: dict
    root_receipt: dict
    disclosure_receipt: dict


def _subject(value):
    if type(value) is not dict or set(value) != {'account_ref','device_ref','session_ref','grant_ref'}:
        raise ValueError()
    for item in value.values():
        hex_digest(item)
    return deepcopy(value)


class ProtectedUniswapQuoteRpc:
    def __init__(self, *, authenticate_channel, registry, max_parallel):
        try:
            if (not callable(authenticate_channel)
                    or not callable(getattr(registry,'prepare_quote_operation',None))
                    or not callable(getattr(registry,'quote_operation_is_current',None))
                    or type(max_parallel) is not int or not 1 <= max_parallel <= 16):
                raise ValueError()
            self._authenticate, self._registry = authenticate_channel, registry
            self._slots = threading.BoundedSemaphore(max_parallel)
            self._pins = (authenticate_channel, registry, registry.prepare_quote_operation,
                          registry.quote_operation_is_current, self._slots)
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_RPC_DEPENDENCIES_REQUIRED') from None

    def _profile(self):
        if (self._authenticate is not self._pins[0] or self._registry is not self._pins[1]
                or (self._registry.prepare_quote_operation,
                    self._registry.quote_operation_is_current) != self._pins[2:4]
                or self._slots is not self._pins[4]):
            raise ValueError()

    def quote(self, channel_session, payload):
        acquired = False
        started = False
        slots = self._slots
        try:
            # Caller cannot add URLs, credentials, approval flags or root receipts.
            body = deepcopy(payload)
            policy = UniswapQuotePolicy(body)
            payload_digest = digest(body)
            self._profile()
            if not slots.acquire(blocking=False):
                raise ValueError()
            acquired = True
            subject = _subject(self._authenticate(channel_session))
            bound = None

            def current():
                self._profile()
                if bound is not None:
                    broker, authority, request = bound
                    if broker.authority is not authority or not authority.matches(request,body):
                        raise ValueError()
                if _subject(self._authenticate(channel_session)) != subject:
                    raise ValueError()
                self._profile()
                if self._registry.quote_operation_is_current(deepcopy(subject),payload_digest) is not True:
                    raise ValueError()
                self._profile()
                if _subject(self._authenticate(channel_session)) != subject:
                    raise ValueError()
                self._profile()
                return True

            current()
            plan = self._registry.prepare_quote_operation(deepcopy(subject),deepcopy(body))
            current()
            if type(plan) is not QuoteOperationPlan or type(plan.broker) is not ProtectedEgressBroker:
                raise ValueError()
            # Own all mutable authorization inputs before further callbacks or I/O.
            request,challenge,receipt,disclosure = deepcopy((plan.request,plan.challenge,
                                                            plan.root_receipt,plan.disclosure_receipt))
            broker = plan.broker
            describe, execute = broker.describe, broker.execute
            authority = broker.authority
            if type(authority) is not QuoteOperationAuthority or not authority.matches(request,body):
                raise ValueError()
            bound = (broker, authority, request)
            expected = describe(route=ROUTE,method='POST',path=PATH,payload=body,
                                classification='private-user',subject_digest=digest(subject))
            if (request != expected or not policy.validate_request(request,body)
                    or type(challenge) is not dict
                    or challenge.get('scope',{}).get('subject') != subject
                    or challenge.get('scope',{}).get('operation') != 'egress.request'
                    or challenge.get('scope',{}).get('resource_digest') != authority.resource_digest):
                raise ValueError()
            current()
            if (broker.describe,broker.execute) != (describe,execute):
                raise ValueError()
            started = True
            result = execute(request=request,payload=body,challenge=challenge,
                             root_receipt=receipt,disclosure_receipt=disclosure,
                             parent_authorize=current)
            current()
            if (broker.describe,broker.execute) != (describe,execute):
                raise ValueError()
            fields={'chainId','tokenIn','tokenOut','amountIn','amountOut','indicativeOnly','executionAuthorized'}
            if (type(result) is not dict or set(result) != fields
                    or type(result['chainId']) is not int
                    or result['chainId'] != body['tokenInChainId']
                    or result['tokenIn'] != body['tokenIn'] or result['tokenOut'] != body['tokenOut']
                    or result['amountIn'] != body['amount']
                    or type(result['amountOut']) is not str
                    or not result['amountOut'].isascii() or not result['amountOut'].isdigit()
                    or not 1 <= len(result['amountOut']) <= 78
                    or result['amountOut'].startswith('0') or int(result['amountOut']) >= 2**256
                    or result['indicativeOnly'] is not True or result['executionAuthorized'] is not False):
                raise ValueError()
            return deepcopy(result)
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_OUTCOME_UNCERTAIN_DO_NOT_RETRY' if started
                                else 'PROTECTED_QUOTE_REQUEST_DENIED') from None
        finally:
            if acquired:
                slots.release()
