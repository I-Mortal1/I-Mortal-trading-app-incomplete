"""Model-independent proposal checks and anchored trade-budget reservations.

Internal library, NOT a signing API, grant issuer, model runner or production
composition. Model text never becomes code, credentials, calldata or a URL.
The independently protected registry/root must approve the actual execution
plan (including fees, recipients, simulation and venue permissions). A lease
from this additional guard cannot replace custody attestation/root receipts.
"""
from copy import deepcopy
import re
import secrets
import uuid

from .common import CustodyDenied, canonical, digest, hex_digest, strict_json
from .journal import AuthorizationJournal
from .private_records import RecordScope

UINT256 = 2**256 - 1
SUBJECT_FIELDS = {'account_ref', 'device_ref', 'session_ref', 'grant_ref'}
ROUTE_FIELDS = {'mode', 'kind', 'venue_ref', 'network_ref', 'asset_in_ref', 'asset_out_ref', 'fee_asset_ref'}
PROPOSAL_FIELDS = ROUTE_FIELDS | {
    'protocol', 'intent_ref', 'amount_in', 'minimum_amount_out',
    'maximum_fee', 'slippage_bps', 'deadline',
}
GRANT_FIELDS = ROUTE_FIELDS | {
    'protocol', 'subject', 'policy_digest', 'workload_digest', 'model_release_digest',
    'policy_revision', 'grant_revision', 'not_before', 'expires_at',
    'maximum_input_per_trade', 'maximum_input_total', 'maximum_fee_per_trade',
    'maximum_fee_total', 'maximum_trades', 'maximum_slippage_bps',
}


def atomic(value, *, allow_zero=False):
    # Decimal strings in native token units; no floats, exponents or ticker prices.
    if not isinstance(value, str) or not re.fullmatch(r'0|[1-9][0-9]{0,77}', value):
        raise CustodyDenied('AGENT_ATOMIC_AMOUNT_REQUIRED')
    number = int(value)
    if number > UINT256 or number < (0 if allow_zero else 1):
        raise CustodyDenied('AGENT_ATOMIC_AMOUNT_REQUIRED')
    return number


def subject_snapshot(subject):
    if not isinstance(subject, dict) or set(subject) != SUBJECT_FIELDS:
        raise CustodyDenied('AGENT_AUTHENTICATED_SUBJECT_REQUIRED')
    return {k: hex_digest(v) for k, v in subject.items()}


def parse_proposal(wire):
    """Accept only bounded JSON bytes/text, never an LLM tool/object instance."""
    try:
        if type(wire) not in (str, bytes):
            raise ValueError()
        size = len(wire.encode('utf-8')) if isinstance(wire, str) else len(wire)
        if size > 4096:
            raise ValueError()
        p = strict_json(wire)
        if not isinstance(p, dict) or set(p) != PROPOSAL_FIELDS or p['protocol'] != 'imortal-agent-proposal-v1':
            raise ValueError()
        if p['mode'] not in ('paper', 'live') or p['kind'] not in ('cex-limit', 'dex-swap'):
            raise ValueError()
        for field in ('intent_ref', 'venue_ref', 'network_ref', 'asset_in_ref', 'asset_out_ref', 'fee_asset_ref'):
            hex_digest(p[field])
        if p['asset_in_ref'] == p['asset_out_ref']:
            raise ValueError()
        atomic(p['amount_in']); atomic(p['minimum_amount_out']); atomic(p['maximum_fee'], allow_zero=True)
        if type(p['slippage_bps']) is not int or not 0 <= p['slippage_bps'] <= 10000:
            raise ValueError()
        if type(p['deadline']) is not int or not 0 <= p['deadline'] < 2**63:
            raise ValueError()
        return p
    except Exception:
        raise CustodyDenied('AGENT_PROPOSAL_REJECTED') from None


class AgentBudgetJournal(AuthorizationJournal):
    """Dedicated externally anchored stream; unknown attempts are never refunded."""

    def __init__(self, *args, codec=None, record_scope=None, **kwargs):
        self.codec = codec
        self.record_scope = record_scope
        super().__init__(*args, **kwargs)

    def _scope(self, request_id):
        try:
            self.record_scope.validate()
            if self.codec is None or self.record_scope.purpose != 'transaction':
                raise ValueError()
            # Namespace/key/tenant come from protected deployment configuration,
            # never from the database envelope or a model-provided record ID.
            reference = digest({'namespace': self.record_scope.record_ref, 'stream': self.stream,
                                'request_id': hex_digest(request_id)})[:32]
            return RecordScope(self.record_scope.tenant_ref, str(uuid.UUID(hex=reference)),
                               self.record_scope.key_ref, 1, 'transaction')
        except Exception:
            raise CustodyDenied('AGENT_PROTECTED_BUDGET_CIPHER_REQUIRED') from None

    def _decode(self, state):
        entries = []
        for event in state.values():
            if set(event) != {'request_id', 'request_digest', 'state', 'sealed'} or event['state'] != 'agent-trade-reservation':
                raise CustodyDenied('AGENT_DEDICATED_BUDGET_STREAM_REQUIRED')
            scope = self._scope(event['request_id'])
            private = self.codec.open(scope, deepcopy(event['sealed']))
            if (set(private) != {'request_id', 'request_digest', 'state', 'budget_scope',
                                'grant_digest', 'intent_ref', 'amount_in', 'maximum_fee', 'issued_at'} or
                any(private[k] != event[k] for k in ('request_id', 'request_digest', 'state'))):
                raise CustodyDenied('AGENT_BUDGET_RECORD_MISMATCH')
            entries.append(private)
        return entries

    def reservations(self):
        """Protected internal accounting only; never expose this to model/UI logs."""
        return self._decode(self._current()[2])

    def reserve(self, *, descriptor, grant, now):
        # Only the guard supplies a registry-verified grant. This journal is not
        # exposed to the model, browser, HTTP handler or a caller-chosen policy.
        scope = digest({k: grant['subject'][k] for k in ('account_ref', 'device_ref', 'grant_ref')})
        grant_digest = digest(grant)
        p = descriptor['proposal']
        amount = atomic(p['amount_in'])
        fee = atomic(p['maximum_fee'], allow_zero=True)
        if type(now) is not int or not grant['not_before'] <= now < min(grant['expires_at'], p['deadline']):
            raise CustodyDenied('AGENT_GRANT_EXPIRED')

        def make(state):
            entries = self._decode(state)
            if any(e['issued_at'] > now for e in entries):
                raise CustodyDenied('AGENT_BUDGET_TIME_ROLLBACK')
            prior = [e for e in entries if e['budget_scope'] == scope]
            # Changing revision/session/model/limits cannot silently reset usage.
            # A new allowance needs a separately user-approved new grant_ref.
            if any(e['grant_digest'] != grant_digest for e in prior):
                raise CustodyDenied('AGENT_BUDGET_GRANT_CHANGED')
            if any(e['intent_ref'] == p['intent_ref'] for e in prior):
                raise CustodyDenied('AGENT_INTENT_ALREADY_RESERVED')
            if (amount > atomic(grant['maximum_input_per_trade']) or
                fee > atomic(grant['maximum_fee_per_trade'], allow_zero=True) or
                len(prior) >= grant['maximum_trades'] or
                sum(int(e['amount_in']) for e in prior) + amount > atomic(grant['maximum_input_total']) or
                sum(int(e['maximum_fee']) for e in prior) + fee > atomic(grant['maximum_fee_total'], allow_zero=True)):
                raise CustodyDenied('AGENT_TRADE_BUDGET_EXCEEDED')
            private = {
                'request_id': secrets.token_hex(32), 'request_digest': digest(descriptor),
                'state': 'agent-trade-reservation', 'budget_scope': scope,
                'grant_digest': grant_digest, 'intent_ref': p['intent_ref'],
                'amount_in': p['amount_in'], 'maximum_fee': p['maximum_fee'], 'issued_at': now,
            }
            encryption_scope = self._scope(private['request_id'])
            return {k: private[k] for k in ('request_id', 'request_digest', 'state')} | {
                'sealed': self.codec.seal(encryption_scope, private)}

        return self._append(make)


class AgentIntentGuard:
    """Additional gate for a protected planner/executor, independent of any LLM.

    registry.lookup(subject) and registry.is_current(grant, now=...) MUST be
    independently authenticated, current, bounded protected implementations.
    They may not accept model-supplied grants or approving development flags.
    execution_plan_digest is supplied by the trusted planner, not model text.
    The root must inspect that exact plan and enforce decoded economic effects.
    """

    def __init__(self, *, authority, budgets, registry, safety, clock,
                 policy_digest, workload_digest, model_release_digest):
        self.authority = authority
        self.budgets = budgets
        self.registry = registry
        self.safety = safety
        self.clock = clock
        self.policy = hex_digest(policy_digest)
        self.workload = hex_digest(workload_digest)
        self.model = hex_digest(model_release_digest)
        self._last_time = -1
        self._leases = {}
        if (not isinstance(budgets, AgentBudgetJournal) or
            budgets.stream == authority.journal.stream or
            budgets.path == authority.journal.path or authority.policy != self.policy):
            raise CustodyDenied('AGENT_SEPARATE_PROTECTED_AUTHORITIES_REQUIRED')

    def _now(self):
        try:
            now = self.clock()
            if type(now) is not int or not 0 <= now < 2**63 or now < self._last_time:
                raise ValueError()
            self._last_time = now
            return now
        except Exception:
            raise CustodyDenied('AGENT_TRUSTED_TIME_REQUIRED') from None

    def _grant(self, subject):
        try:
            before = self._now()
            g = deepcopy(self.registry.lookup(deepcopy(subject)))
            if not isinstance(g, dict) or set(g) != GRANT_FIELDS or g['protocol'] != 'imortal-agent-trade-grant-v1':
                raise ValueError()
            if subject_snapshot(g['subject']) != subject:
                raise ValueError()
            if any(g[k] != v for k, v in (
                ('policy_digest', self.policy), ('workload_digest', self.workload),
                ('model_release_digest', self.model))):
                raise ValueError()
            for k in ('policy_revision', 'grant_revision', 'maximum_trades'):
                if type(g[k]) is not int or not 1 <= g[k] <= 1000000:
                    raise ValueError()
            if any(type(g[k]) is not int for k in ('not_before', 'expires_at')):
                raise ValueError()
            if not 0 <= g['not_before'] <= before < g['expires_at'] < 2**63:
                raise ValueError()
            if type(g['maximum_slippage_bps']) is not int or not 0 <= g['maximum_slippage_bps'] <= 10000:
                raise ValueError()
            if atomic(g['maximum_input_per_trade']) > atomic(g['maximum_input_total']):
                raise ValueError()
            if atomic(g['maximum_fee_per_trade'], allow_zero=True) > atomic(g['maximum_fee_total'], allow_zero=True):
                raise ValueError()
            if self.registry.is_current(deepcopy(g), now=before) is not True:
                raise ValueError()
            if self._now() >= g['expires_at']:
                raise ValueError()
            return g
        except Exception:
            raise CustodyDenied('AGENT_CURRENT_PROTECTED_GRANT_REQUIRED') from None

    def describe(self, wire, *, subject, execution_plan_digest):
        subject = subject_snapshot(subject)
        p = parse_proposal(wire)
        g = self._grant(subject)
        now = self._now()
        if (any(p[k] != g[k] for k in ROUTE_FIELDS) or
            not now < p['deadline'] <= min(now + 120, g['expires_at']) or
            p['slippage_bps'] > g['maximum_slippage_bps'] or
            atomic(p['amount_in']) > atomic(g['maximum_input_per_trade']) or
            atomic(p['maximum_fee'], allow_zero=True) > atomic(g['maximum_fee_per_trade'], allow_zero=True)):
            raise CustodyDenied('AGENT_PROPOSAL_OUTSIDE_GRANT')
        return {
            'protocol': 'imortal-agent-trade-plan-v1', 'subject': subject,
            'proposal': p, 'grant_digest': digest(g),
            'execution_plan_digest': hex_digest(execution_plan_digest),
            'policy_digest': self.policy, 'workload_digest': self.workload,
            'model_release_digest': self.model,
            'policy_revision': g['policy_revision'], 'grant_revision': g['grant_revision'],
        }

    def issue(self, descriptor):
        d = self._descriptor(descriptor)
        return self.authority.issue(
            subject=d['subject'], operation=self._operation(d), resource_digest=digest(d),
            workload_digest=self.workload, policy_revision=d['policy_revision'],
            grant_revision=d['grant_revision'])

    @staticmethod
    def _operation(descriptor):
        return 'exchange.order' if descriptor['proposal']['kind'] == 'cex-limit' else 'wallet.sign'

    def _descriptor(self, descriptor):
        try:
            d = deepcopy(descriptor)
            expected = self.describe(canonical(d['proposal']), subject=d['subject'],
                                     execution_plan_digest=d['execution_plan_digest'])
            if canonical(d) != canonical(expected):
                raise ValueError()
            return expected
        except Exception:
            raise CustodyDenied('AGENT_EXACT_CURRENT_PLAN_REQUIRED') from None

    def consume(self, descriptor, *, challenge, root_receipt):
        d = self._descriptor(descriptor)
        c = deepcopy(challenge)
        scope = c.get('scope', {})
        if (scope.get('subject') != d['subject'] or scope.get('operation') != self._operation(d) or
            scope.get('policy_revision') != d['policy_revision'] or
            scope.get('grant_revision') != d['grant_revision'] or
            scope.get('workload_digest') != self.workload):
            raise CustodyDenied('AGENT_EXACT_ROOT_SCOPE_REQUIRED')
        if len(self._leases) >= 128:
            raise CustodyDenied('AGENT_INFLIGHT_LIMIT')
        operation = self.authority.consume(c, deepcopy(root_receipt), resource_digest=digest(d))
        try:
            if self.safety is None:
                raise CustodyDenied('AGENT_SIGNING_SAFETY_REQUIRED')
            safety = self.safety.acquire(deepcopy(d['subject']), policy_digest=self.policy,
                                         request_id=operation['request_id'])
            self.authority.revalidate(operation)
            g = self._grant(d['subject'])
            if digest(g) != d['grant_digest']:
                raise CustodyDenied('AGENT_GRANT_CHANGED')
            self.budgets.reserve(descriptor=d, grant=g, now=self._now())
            token = secrets.token_hex(32)
            self._leases[token] = (d, operation, safety)
            try:
                self.revalidate(token)
            except Exception:
                self._leases.pop(token, None)
                raise
            return token
        except Exception:
            try:
                self.authority.finish(operation)
            except Exception:
                pass
            raise CustodyDenied('AGENT_TRADE_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    def revalidate(self, lease):
        """Call at the irreversible execution boundary AND before returning output."""
        try:
            d, operation, safety = self._leases[lease]
            if self._now() >= d['proposal']['deadline']:
                raise ValueError()
            self.authority.revalidate(operation)
            if self.safety.revalidate(safety) is not True:
                raise ValueError()
            if digest(self._grant(d['subject'])) != d['grant_digest']:
                raise ValueError()
            # Also detect loss/rollback of budget authority before any effect.
            self.budgets.reservations()
            self.authority.revalidate(operation)
            if self.safety.revalidate(safety) is not True or self._now() >= d['proposal']['deadline']:
                raise ValueError()
            return True
        except Exception:
            raise CustodyDenied('AGENT_TRADE_LEASE_NOT_CURRENT') from None

    def finish(self, lease, *, result_digest=None):
        try:
            _, operation, _ = self._leases[lease]
        except Exception:
            raise CustodyDenied('AGENT_TRADE_LEASE_NOT_CURRENT') from None
        try:
            if result_digest is not None:
                self.revalidate(lease)
            self.authority.finish(operation, result_digest=result_digest)
        except Exception:
            try:
                self.authority.finish(operation)
            except Exception:
                pass
            raise CustodyDenied('AGENT_TRADE_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            self._leases.pop(lease, None)
