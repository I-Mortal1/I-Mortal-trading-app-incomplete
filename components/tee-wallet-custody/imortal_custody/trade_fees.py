"""Encrypted, externally anchored fee-attempt accounting; internal library only.

NOT fill verification, user consent, a quote authority or a signer. The protected
planner/root must independently verify all of these and decode the exact fee
transaction. No browser/LLM/provider assertion can authorize this journal.
Agent grant/execution digests are mandatory binding fields, not evidence by
themselves; protected settlement must independently verify them.
Dedicated stream/record-key release required. No automatic retry after reserve.
"""
from copy import deepcopy
import uuid
from .common import CustodyDenied, digest, hex_digest
from .journal import AuthorizationJournal
from .private_records import RecordScope

IDENTITY = {'wallet_ref', 'venue_ref', 'source_account_ref', 'order_ref'}
PLAN = IDENTITY | {'receipt_digest', 'policy_digest', 'execution_plan_digest',
                   'gas_units', 'provider_units', 'agent_grant_ref', 'agent_execution_digest'}
TRANSITIONS = {'reserved': {'signing'}, 'signing': {'signed', 'uncertain'},
               'signed': {'submitted', 'uncertain'}, 'submitted': {'confirmed', 'uncertain', 'failed'},
               'uncertain': {'confirmed', 'failed'}, 'confirmed': set(), 'failed': set()}


class TradeFeeJournal(AuthorizationJournal):
    def __init__(self, *args, codec=None, record_scope=None, **kwargs):
        self.codec = codec
        self.record_scope = record_scope
        super().__init__(*args, **kwargs)

    def _scope(self, slot):
        try:
            self.record_scope.validate()
            if self.record_scope.purpose != 'transaction' or self.codec is None:
                raise ValueError()
            ref = digest({'namespace': self.record_scope.record_ref, 'stream': self.stream, 'slot': slot})[:32]
            return RecordScope(self.record_scope.tenant_ref, str(uuid.UUID(hex=ref)), self.record_scope.key_ref, 1, 'transaction')
        except Exception:
            raise CustodyDenied('FEE_PROTECTED_RECORD_CIPHER_REQUIRED') from None

    def _open(self, event):
        if set(event) != {'request_id', 'request_digest', 'state', 'sealed'} or event['state'] != 'fee-settlement-record':
            raise CustodyDenied('FEE_DEDICATED_STREAM_REQUIRED')
        scope = self._scope(event['request_id'])
        value = self.codec.open(scope, deepcopy(event['sealed']))
        if (not isinstance(value, dict) or set(value) != {'slot', 'plan', 'stage', 'updated_at', 'transaction_ref'} or
            value['slot'] != event['request_id'] or self._plan(value['plan']) != value['plan'] or digest(value['plan']) != event['request_digest'] or
            value['stage'] not in TRANSITIONS):
            raise CustodyDenied('FEE_RECORD_MISMATCH')
        return value

    def _seal(self, value):
        slot = value['slot']
        return {'request_id': slot, 'request_digest': digest(value['plan']), 'state': 'fee-settlement-record',
                'sealed': self.codec.seal(self._scope(slot), value)}

    @staticmethod
    def _plan(value):
        from .agent_intents import atomic
        if not isinstance(value, dict) or set(value) != PLAN:
            raise CustodyDenied('EXACT_PROTECTED_FEE_PLAN_REQUIRED')
        p = deepcopy(value)
        for k in PLAN - {'gas_units', 'provider_units'}:
            hex_digest(p[k])
        if any(p[k]=='0'*64 for k in ('agent_grant_ref','agent_execution_digest')):
            raise CustodyDenied('AGENT_FEE_PROVENANCE_REQUIRED')
        if atomic(p['gas_units'], allow_zero=True) + atomic(p['provider_units'], allow_zero=True) >= 50000:
            raise CustodyDenied('FEE_GROSS_CAP_EXHAUSTED')
        return p

    def reserve_fee(self, plan, *, now):
        p = self._plan(plan)
        if type(now) is not int or not 0 <= now < 2**63:
            raise CustodyDenied('FEE_TRUSTED_TIME_REQUIRED')
        # Not scoped by grant/device/release/receipt revisions. A new quote or
        # renewed grant or changed wallet may never charge the same source order again.
        slot = digest({'protocol': 'imortal-completed-order-fee-v2', **{k: p[k] for k in IDENTITY-{'wallet_ref'}}})
        def make(state):
            records = [self._open(e) for e in state.values()]
            if any(r['updated_at'] > now for r in records):
                raise CustodyDenied('FEE_TIME_ROLLBACK')
            if slot in state:
                raise CustodyDenied('FEE_ORDER_ALREADY_RESERVED')
            return self._seal({'slot': slot, 'plan': p, 'stage': 'reserved', 'updated_at': now, 'transaction_ref': None})
        self._append(make)
        return slot

    def transition_fee(self, slot, expected, target, *, now, transaction_ref=None):
        hex_digest(slot)
        if target not in TRANSITIONS.get(expected, set()) or type(now) is not int or not 0 <= now < 2**63:
            raise CustodyDenied('FEE_INVALID_TRANSITION')
        if transaction_ref is not None:
            hex_digest(transaction_ref)
        def make(state):
            if slot not in state:
                raise CustodyDenied('FEE_ATTEMPT_NOT_FOUND')
            value = self._open(state[slot])
            if value['stage'] != expected or now < value['updated_at']:
                raise CustodyDenied('FEE_STATE_NOT_CURRENT')
            old_ref = value['transaction_ref']
            if old_ref is not None and transaction_ref not in (None, old_ref):
                raise CustodyDenied('FEE_TRANSACTION_SUBSTITUTION')
            ref = transaction_ref or old_ref
            if target in ('signed', 'submitted', 'confirmed', 'failed') and ref is None:
                raise CustodyDenied('FEE_TRANSACTION_REFERENCE_REQUIRED')
            return self._seal({**value, 'stage': target, 'updated_at': now, 'transaction_ref': ref})
        self._append(make)

    def fee_status(self, slot):
        hex_digest(slot)
        event = self.current(slot)
        if event is None:
            return None
        return self._open(event)
