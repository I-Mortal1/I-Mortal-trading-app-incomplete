"""Explicit quote planning with existing root authority; no default trust services.

Construct only inside the approved protected request factory. Binding, disclosure
and root services must independently authorize the real enrolled subject.
"""
from copy import deepcopy
import secrets
from .common import CustodyDenied, digest, hex_digest
from .egress import ProtectedEgressBroker
from .operation_authority import UserOperationAuthority
from .uniswap_egress import UniswapQuotePolicy, ROUTE, PATH
from .uniswap_quote_rpc import QuoteOperationAuthority, QuoteOperationPlan, _subject


class ProtectedQuoteOperationRegistry:
    def __init__(self, *, authority, bindings, broker_factory, root_committer,
                 disclosure_issuer):
        try:
            if (type(authority) is not UserOperationAuthority
                    or not all(callable(fn) for fn in
                               (broker_factory, root_committer, disclosure_issuer))
                    or not all(callable(getattr(bindings, name, None)) for name in
                               ('resolve_quote_binding','quote_binding_is_current',
                                'quote_request_is_current'))):
                raise ValueError()
            self._authority, self._bindings = authority, bindings
            self._factory, self._commit, self._disclose = broker_factory, root_committer, disclosure_issuer
            self._pins = (authority, bindings, broker_factory, root_committer, disclosure_issuer,
                          bindings.resolve_quote_binding, bindings.quote_binding_is_current,
                          bindings.quote_request_is_current, authority.issue, authority.root_intent)
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_REGISTRY_REQUIRED') from None

    def _profile(self):
        if ((self._authority,self._bindings,self._factory,self._commit,self._disclose) != self._pins[:5]
                or (self._bindings.resolve_quote_binding,self._bindings.quote_binding_is_current,
                    self._bindings.quote_request_is_current,self._authority.issue,
                    self._authority.root_intent) != self._pins[5:]):
            raise ValueError()

    def quote_operation_is_current(self, subject, payload_digest):
        try:
            self._profile()
            subject=_subject(subject);hex_digest(payload_digest)
            allowed=self._bindings.quote_request_is_current(deepcopy(subject),payload_digest)
            self._profile()
            return allowed is True
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_CURRENT_AUTHORITY_REQUIRED') from None

    def prepare_quote_operation(self, subject, payload):
        try:
            self._profile()
            subject,body=_subject(subject),deepcopy(payload)
            policy=UniswapQuotePolicy(body);payload_digest=digest(body)
            if self.quote_operation_is_current(subject,payload_digest) is not True:
                raise ValueError()
            binding=deepcopy(self._bindings.resolve_quote_binding(deepcopy(subject),payload_digest))
            if (type(binding) is not dict or set(binding) !=
                    {'binding_ref','chain_id','swapper','workload_digest','policy_revision','grant_revision'}
                    or type(binding['chain_id']) is not int
                    or binding['chain_id'] != body['tokenInChainId']
                    or type(binding['swapper']) is not str
                    or binding['swapper'].lower() != body['swapper'].lower()
                    or any(type(binding[k]) is not int or binding[k] <= 0
                           for k in ('policy_revision','grant_revision'))):
                raise ValueError()
            hex_digest(binding['binding_ref']);hex_digest(binding['workload_digest'])

            def current():
                self._profile()
                if self.quote_operation_is_current(subject,payload_digest) is not True:
                    raise ValueError()
                if self._bindings.quote_binding_is_current(deepcopy(subject),payload_digest,
                                                          deepcopy(binding)) is not True:
                    raise ValueError()
                self._profile()
                if self.quote_operation_is_current(subject,payload_digest) is not True:
                    raise ValueError()
                return True

            current()
            candidate=self._factory(deepcopy(body),self._authority)
            current()
            if type(candidate) is not ProtectedEgressBroker or candidate.authority is not self._authority:
                raise ValueError()
            # A fresh broker avoids replacing the authority of another in-flight
            # request if a factory accidentally reuses a broker instance.
            broker=ProtectedEgressBroker(authority=self._authority,routes=candidate.routes,
                                         transport=candidate.transport,disclosure=candidate.disclosure,
                                         inspection=candidate.inspection)
            request=broker.describe(route=ROUTE,method='POST',path=PATH,payload=body,
                                    classification='private-user',subject_digest=digest(subject))
            if not policy.validate_request(request,body):
                raise ValueError()
            # Both independent services receive snapshots, not mutable plan state.
            disclosure=deepcopy(self._disclose(request=deepcopy(request),subject=deepcopy(subject),
                                              authorize=current))
            current()
            if type(disclosure) is not dict:
                raise ValueError()
            adapter=QuoteOperationAuthority(authority=self._authority,request=request,payload=body,
                                             operation_nonce=secrets.token_hex(32))
            broker.authority=adapter
            challenge=self._authority.issue(subject=deepcopy(subject),operation='egress.request',
                resource_digest=adapter.resource_digest,workload_digest=binding['workload_digest'],
                policy_revision=binding['policy_revision'],grant_revision=binding['grant_revision'])
            current()
            receipt=deepcopy(self._commit(challenge=deepcopy(challenge),
                root_intent=self._authority.root_intent(deepcopy(challenge)),authorize=current))
            current()
            if type(receipt) is not dict:
                raise ValueError()
            # Preserve binding-specific revocation checks during the actual I/O,
            # including after root commit and before publishing the quote result.
            original_execute=broker.execute
            def execute(**kwargs):
                parent=kwargs.pop('parent_authorize',None)
                if not callable(parent):
                    raise CustodyDenied('PROTECTED_QUOTE_PARENT_REQUIRED')
                def combined():
                    current()
                    if parent() is not True:
                        raise CustodyDenied('PROTECTED_QUOTE_PARENT_REQUIRED')
                    current()
                    return True
                return original_execute(**kwargs,parent_authorize=combined)
            broker.execute=execute
            return QuoteOperationPlan(broker,deepcopy(request),deepcopy(challenge),receipt,disclosure)
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_PLAN_DENIED_OR_UNCERTAIN') from None
