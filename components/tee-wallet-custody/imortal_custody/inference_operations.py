"""Root-authorized inference workflows; encrypted intents and public results only.

This is not a production issuer, provider account implementation or HTTP listener.
A deployment must supply attested handlers and an independently current registry.
No browser-provided URLs, credentials, private keys or approval booleans are read.
"""
from copy import deepcopy
import re
import uuid
from .common import CustodyDenied, canonical, digest, hex_digest
from .operation_authority import UserOperationAuthority
from .anchored_records import AnchoredPrivateRecordRepository
from .private_records import snapshot_record_scope
from .egress import ProtectedEgressBroker

PROVIDERS = frozenset({'surplus', 'nosana', 'morpheus', 'akash', 'io-net'})
OPERATIONS = frozenset({'account.status', 'account.link', 'account.create',
                        'account.disconnect', 'analytics.collect', 'service.prepare',
                        'service.serve', 'market.publish'})
ACCOUNT_FIELDS = frozenset({'providerId', 'status', 'connected', 'accountKind',
                           'existingAccountAvailable', 'embeddedEnrollmentAvailable',
                           'canPublish', 'canEarn', 'canTrade', 'remoteCredentialRevoked'})


def public_result(action, provider, value):
    """Reject unknown/secret-bearing fields; do not merely strip a token echo."""
    try:
        if type(value) is not dict or len(canonical(value)) > 65536:
            raise ValueError()
        if action.startswith('account.'):
            if (not set(value) <= ACCOUNT_FIELDS or value.get('providerId') != provider
                    or type(value.get('connected')) is not bool
                    or value.get('status') not in {'not-connected', 'connected', 'reserved',
                        'uncertain', 'verification-required', 'disconnected',
                        'reauthorization-required', 'tee-setup-required'}
                    or value.get('connected') != (value.get('status') == 'connected')
                    or value.get('accountKind') not in {None, 'seller', 'inference-consumer'}
                    or value.get('connected') and value.get('accountKind') is None
                    or any(value.get(k) is not False for k in ('canPublish', 'canEarn', 'canTrade'))
                    or any(type(value.get(k)) is not bool for k in
                           ('existingAccountAvailable', 'embeddedEnrollmentAvailable'))
                    or 'remoteCredentialRevoked' in value and value['remoteCredentialRevoked'] is not False):
                raise ValueError()
        elif action == 'analytics.collect':
            if (set(value) != {'holdingId', 'collected', 'draftPrepared', 'externalPublication', 'sold'}
                    or str(uuid.UUID(value['holdingId'])) != value['holdingId']
                    or value['collected'] is not True or type(value['draftPrepared']) is not bool
                    or value['externalPublication'] is not False or value['sold'] is not False):
                raise ValueError()
        elif action == 'service.prepare':
            if (set(value) != {'serviceId', 'providerId', 'status'} or value['providerId'] != provider
                    or str(uuid.UUID(value['serviceId'])) != value['serviceId'] or value['status'] != 'draft'):
                raise ValueError()
        elif action == 'market.publish':
            if (set(value) != {'providerId', 'offerId', 'published', 'sold', 'paid'}
                    or value['providerId'] != provider or value['published'] is not True
                    or value['sold'] is not False or value['paid'] is not False
                    or not isinstance(value['offerId'], str)
                    or not re.fullmatch(r'[-A-Za-z0-9_]{1,160}', value['offerId'])):
                raise ValueError()
        elif action == 'service.serve':
            # Serving output uses its own isolated executor and buyer-response
            # schema. This bridge releases a receipt, never the private prompt or
            # raw model output to the account-onboarding client.
            if (set(value) != {'responseRef', 'completed', 'charged'}
                    or not hex_digest(value['responseRef']) or value['completed'] is not True
                    or type(value['charged']) is not bool):
                raise ValueError()
        else:
            raise ValueError()
        return deepcopy(value)
    except Exception:
        raise CustodyDenied('INFERENCE_PUBLIC_RESPONSE_REJECTED') from None


class ProtectedInferenceOperations:
    def __init__(self, *, authority=None, records=None, registry=None, handlers=None,
                 egress=None, clock=None):
        if (not isinstance(authority, UserOperationAuthority)
                or not isinstance(records, AnchoredPrivateRecordRepository)
                or not isinstance(egress, ProtectedEgressBroker) or egress.authority is not authority
                or registry is None or not callable(getattr(registry, 'scope_for_intent', None))
                or not callable(getattr(registry, 'is_current', None)) or not callable(clock)
                or type(handlers) is not dict or not set(handlers) <= PROVIDERS
                or any(not callable(getattr(h, 'execute', None)) for h in handlers.values())):
            raise CustodyDenied('PROTECTED_INFERENCE_COMPOSITION_REQUIRED')
        self.authority = authority
        self.records = records
        self.registry = registry
        self.handlers = dict(handlers)
        self.egress = egress
        self.clock = clock
        self.last_time = -1

    def _now(self):
        now = self.clock()
        if type(now) is not int or now < 0 or now < self.last_time:
            raise CustodyDenied('TRUSTED_INFERENCE_TIME_REQUIRED')
        self.last_time = now
        return now

    @staticmethod
    def describe(*, provider_id, action, subject_digest, intent_ref, intent_digest):
        try:
            if provider_id not in PROVIDERS or action not in OPERATIONS:
                raise ValueError()
            if provider_id == 'io-net' and action == 'account.create':
                raise ValueError()  # No supported embedded signup contract verified.
            if action == 'market.publish' and provider_id != 'surplus':
                raise ValueError()  # Other publication adapters are not implemented.
            return {'protocol': 'imortal-protected-inference-v1', 'provider_id': provider_id,
                    'action': action, 'subject_digest': hex_digest(subject_digest),
                    'intent_ref': hex_digest(intent_ref), 'intent_digest': hex_digest(intent_digest)}
        except Exception:
            raise CustodyDenied('INFERENCE_OPERATION_NOT_SUPPORTED') from None

    @staticmethod
    def execution_slot(request):
        # A new grant/policy revision must not repeat a completed or uncertain
        # provider effect for the same independently registered intent.
        return digest({'protocol':'imortal-inference-once-v1',
                       'provider_id':request['provider_id'],'intent_ref':request['intent_ref']})

    def challenge(self, *, request, subject, workload_digest, policy_revision, grant_revision):
        expected=self.describe(**{k:request[k] for k in
            ('provider_id','action','subject_digest','intent_ref','intent_digest')})
        if request!=expected or digest(subject)!=request['subject_digest']:
            raise CustodyDenied('INFERENCE_ROOT_AUTHORIZATION_REQUIRED')
        return self.authority.issue(subject=subject,operation='inference.'+request['action'],
            resource_digest=digest(request),workload_digest=workload_digest,
            policy_revision=policy_revision,grant_revision=grant_revision,
            execution_slot=self.execution_slot(request))

    def execute(self, *, request, challenge, root_receipt):
        try:
            request, challenge, root_receipt = deepcopy((request, challenge, root_receipt))
            if type(request) is not dict or set(request) != {'protocol', 'provider_id', 'action',
                    'subject_digest', 'intent_ref', 'intent_digest'}:
                raise ValueError()
            expected = self.describe(**{k: request[k] for k in
                ('provider_id', 'action', 'subject_digest', 'intent_ref', 'intent_digest')})
            if request != expected or request['provider_id'] not in self.handlers:
                raise ValueError()
            scope = challenge['scope']
            stored=self.authority.journal.current(challenge['request_id'])
            if not stored or stored.get('execution_slot')!=self.execution_slot(request):
                raise ValueError()
            if (scope['operation'] != 'inference.' + request['action']
                    or digest(scope['subject']) != request['subject_digest']):
                raise ValueError()
        except Exception:
            raise CustodyDenied('INFERENCE_ROOT_AUTHORIZATION_REQUIRED') from None
        consumed = self.authority.consume(challenge, root_receipt, resource_digest=digest(request))
        try:
            intent = None
            def fresh_intent():
                now = self._now()
                if intent is not None and now >= intent['expires_at']:
                    raise CustodyDenied('INFERENCE_INTENT_EXPIRED')
            def authorize():
                fresh_intent()
                self.authority.revalidate(consumed)
                if self.registry.is_current(deepcopy(request), deepcopy(scope), self._now()) is not True:
                    raise CustodyDenied('INFERENCE_AUTHORIZATION_REVOKED')
                fresh_intent()
                self.authority.revalidate(consumed)
                fresh_intent()
                return True

            authorize()
            record_scope = snapshot_record_scope(self.registry.scope_for_intent(deepcopy(request), deepcopy(scope)))
            if record_scope.purpose != 'inference':
                raise CustodyDenied('INFERENCE_RECORD_SCOPE_REQUIRED')
            authorize()
            intent = self.records.read(record_scope)
            # The root commits the immutable protected intent, not caller flags.
            if (set(intent) != {'protocol', 'subject_digest', 'provider_id', 'action',
                                'expires_at', 'parameters'}
                    or intent['protocol'] != 'imortal-inference-intent-v1'
                    or digest(intent) != request['intent_digest']
                    or any(intent[k] != request[k] for k in ('subject_digest', 'provider_id', 'action'))
                    or type(intent['expires_at']) is not int or self._now() >= intent['expires_at']
                    or type(intent['parameters']) is not dict or len(canonical(intent)) > 16384):
                raise CustodyDenied('INFERENCE_INTENT_MISMATCH')
            authorize()
            # Handler is deployment-owned code inside the isolated TEE workload.
            # It must use authorize before every key/record/egress effect. Each
            # provider request additionally needs its own broker root receipt and
            # exact private-disclosure permission. No network fallback is supplied.
            result = self.handlers[request['provider_id']].execute(
                deepcopy(request), deepcopy(intent), egress=self.egress, authorize=authorize)
            authorize()
            result = public_result(request['action'], request['provider_id'], result)
            result_digest = digest(result)
            self.authority.finish(consumed, result_digest=result_digest)
            # Durable anchoring can outlast a root receipt or policy revision.
            # Publication checks must never revive spending authorization.
            fresh_intent()
            self.authority.revalidate_completed(consumed, result_digest=result_digest)
            if self.registry.is_current(deepcopy(request), deepcopy(scope), self._now()) is not True:
                raise CustodyDenied('INFERENCE_AUTHORIZATION_REVOKED')
            fresh_intent()
            self.authority.revalidate_completed(consumed, result_digest=result_digest)
            fresh_intent()
            return result
        except Exception:
            try:
                self.authority.finish(consumed)
            except Exception:
                pass
            raise CustodyDenied('INFERENCE_OUTCOME_UNCERTAIN_DO_NOT_RETRY') from None
