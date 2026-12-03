"""Immutable protected signup consent receipt; never wallet spending authority."""
from copy import deepcopy
import hashlib
from .common import CustodyDenied,digest,hex_digest
from .private_records import RecordScope
from .registration_tee import RegistrationTeeAuthority
from .registration_risk_policy import VERSION as RISK_VERSION, DIGEST as RISK_DIGEST

POLICY_VERSION = 'imortal-platform-fee-v4'
POLICY_TEXT = 'I agree to the I-Mortal trading fee policy. Ordinary DEX agent orders carry a fixed fee of 0.05 USDC per fully completed live order, including collection gas and settlement-provider costs within that amount, collected in native USDC on Base. All CEX orders are exempt from the fixed I-Mortal platform fee: no 0.05 USDC debit, wallet fee reserve or separate I-Mortal withdrawal applies. CEX revenue is limited to exchange-paid broker rebates or revenue sharing under each approved provider program. The exchange determines eligible trades, rates, fee currencies, settlement timing and adjustments; no universal broker rate or guaranteed rebate applies. No additional user markup is configured or authorized by this policy. The applicable exchange fee schedule and broker relationship must be disclosed before live trading. Hyperliquid uses only its separately disclosed and user-approved builder fee on eligible fills, with no additional 0.05 USDC platform fee. Hyperliquid sets maximum builder rates of 0.1% for perpetuals and 1% for eligible spot sells; spot buys are not covered by this builder-fee mechanism. There is no mandatory standard builder rate. The exact configured rate must be shown and approved before Hyperliquid trading; no rate is currently configured. Partial fills may incur Hyperliquid builder fees even if the rest of the order is cancelled. Manual Swap, Buy, Sell, Receive and Send actions, including individual chat-requested transactions, are exempt from the fixed platform fee. For the ordinary DEX fixed fee, paper, failed and cancelled orders are excluded and no fee is charged per partial fill. I authorize fixed-fee collection only for ordinary DEX agent trades within my separately approved bounded fee permission. Missing, expired or revoked trading authorization blocks new live agent orders; missing fee funding blocks only trades subject to the ordinary DEX fixed fee. Separate trading, network, exchange or bridging costs are not included. On-chain fee recipients are public. Live broker integrations and collection are not currently active.'
POLICY_DIGEST = hashlib.sha256(POLICY_TEXT.encode('utf-8')).hexdigest()


class ProtectedRegistrationConsent:
    def __init__(self, *, journal, authority, codec, resolve_scope, admission, clock, bootstrap_validity_seconds):
        if (type(authority) is not RegistrationTeeAuthority or type(bootstrap_validity_seconds) is not int
                or not 60<=bootstrap_validity_seconds<=900):
            raise CustodyDenied('PROTECTED_CONSENT_COMPOSITION_REQUIRED')
        self.journal,self.authority,self.codec=journal,authority,codec
        self.resolve_scope,self.admission,self.clock=resolve_scope,admission,clock
        self.validity=bootstrap_validity_seconds

    @staticmethod
    def slot(account):return digest({'protocol':'imortal-registration-consent-slot-v1','account_ref':hex_digest(account)})

    @staticmethod
    def describe(*, subject, registration_ref, action, intent_ref, acceptance_ref, accepted, policy_version, policy_digest, risk_accepted, risk_version, risk_digest):
        try:
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for value in [*subject.values(),registration_ref,intent_ref,acceptance_ref]:hex_digest(value)
            if (action not in {'accept','read'} or type(accepted) is not bool
                    or accepted!=(action=='accept') or policy_version!=POLICY_VERSION or policy_digest!=POLICY_DIGEST
                    or type(risk_accepted) is not bool or risk_accepted!=(action=='accept')
                    or risk_version!=RISK_VERSION or risk_digest!=RISK_DIGEST):raise ValueError()
            return {'protocol':'imortal-registration-consent-v2','account_ref':subject['account_ref'],
                'device_ref':subject['device_ref'],'subject_digest':digest(subject),'registration_ref':registration_ref,
                'action':action,'intent_ref':intent_ref,'acceptance_ref':acceptance_ref,'accepted':accepted,
                'policy_version':policy_version,'policy_digest':policy_digest,'risk_accepted':risk_accepted,
                'risk_version':risk_version,'risk_digest':risk_digest}
        except Exception:raise CustodyDenied('CURRENT_EXPLICIT_REGISTRATION_CONSENT_REQUIRED') from None

    def _scope(self,account):
        scope=self.resolve_scope(account,1)
        if type(scope) is not RecordScope or type(scope.purpose) is not str or type(scope.revision) is not int or scope.purpose!='profile' or scope.revision!=1:raise ValueError()
        scope.validate();return scope

    def _load(self,account):
        event=self.journal.current(self.slot(account))
        if event is None:return None,None
        commit=self.authority.journal.current(event['operation_id'])
        if (event.get('state')!='registration-consent' or event.get('account_ref')!=account or not commit
                or commit['state']!='signed' or commit['signature_digest']!=digest(event)):raise ValueError()
        value=self.codec.open(self._scope(account),event['envelope'])
        if (set(value)!={'account_ref','device_ref','registration_ref','policy_version','policy_digest','accepted_at',
                        'bootstrap_expires_at','acceptance_ref','risk_version','risk_digest'}
                or any(value[k]!=event[k] for k in ('account_ref','device_ref','registration_ref','accepted_at','bootstrap_expires_at'))
                or value['policy_version']!=POLICY_VERSION or value['policy_digest']!=POLICY_DIGEST
                or value['risk_version']!=RISK_VERSION or value['risk_digest']!=RISK_DIGEST):raise ValueError()
        return event,value

    def verified_for_registration(self, *, subject, registration_ref, revision, operation_id, authorize):
        authorize()
        if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
        for value in [*subject.values(),registration_ref,operation_id]:hex_digest(value)
        if type(revision) is not int or revision!=1:return False
        event,_=self._load(subject['account_ref'])
        if (not event or event['device_ref']!=subject['device_ref'] or event['registration_ref']!=registration_ref
                or event['operation_id']!=operation_id):return False
        now=self.clock()
        if type(now) is not int or not event['accepted_at']<=now<event['bootstrap_expires_at']:return False
        if self.admission is None or self.admission.is_current(subject=deepcopy(subject),
                registration_ref=registration_ref,acceptance_ref=event['acceptance_ref'],
                policy_digest=POLICY_DIGEST,risk_digest=RISK_DIGEST,authorize=authorize) is not True:return False
        authorize()
        after=self.clock()
        return (type(after) is int and now<=after<event['bootstrap_expires_at']
                and self.journal.current(event['request_id'])==event)

    def apply(self, *, plan, challenge, root_receipt):
        try:
            plan,challenge,root_receipt=deepcopy((plan,challenge,root_receipt))
            subject=challenge['scope']['subject']
            if (plan!=self.describe(subject=subject,**{k:plan[k] for k in ('registration_ref','action','intent_ref',
                    'acceptance_ref','accepted','policy_version','policy_digest','risk_accepted','risk_version','risk_digest')})
                    or challenge['scope']['operation']!=('record.read' if plan['action']=='read' else 'record.write')):raise ValueError()
        except Exception:raise CustodyDenied('CONSENT_ROOT_SCOPE_REQUIRED') from None
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        committed=None;observed=[0]
        try:
            def authorize():
                if committed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=committed)
                now=self.clock()
                if type(now) is not int or not observed[0]<=now<2**63-self.validity:raise ValueError()
                observed[0]=now;return now
            authorize();old,_=self._load(plan['account_ref']);authorize()
            if plan['action']=='read':
                if (not old or old['device_ref']!=plan['device_ref'] or old['registration_ref']!=plan['registration_ref']):raise ValueError()
                event=old
            else:
                if old is not None or self.admission is None:raise ValueError()
                if self.admission.verify_acceptance(subject=deepcopy(subject),registration_ref=plan['registration_ref'],
                        acceptance_ref=plan['acceptance_ref'],policy_version=POLICY_VERSION,policy_digest=POLICY_DIGEST,
                        risk_version=RISK_VERSION,risk_digest=RISK_DIGEST,
                        intent_ref=plan['intent_ref'],authorize=authorize) is not True:raise ValueError()
                now=authorize()
                value={**{k:plan[k] for k in ('account_ref','device_ref','registration_ref','acceptance_ref','policy_version','policy_digest','risk_version','risk_digest')},
                       'accepted_at':now,'bootstrap_expires_at':now+self.validity}
                envelope=self.codec.seal(self._scope(plan['account_ref']),value)
                event={'request_id':self.slot(plan['account_ref']),'state':'registration-consent','revision':1,
                    **{k:value[k] for k in ('account_ref','device_ref','registration_ref','acceptance_ref','accepted_at','bootstrap_expires_at')},
                    'operation_id':operation['request_id'],'envelope':envelope}
                def append(state):
                    if event['request_id'] in state:raise ValueError()
                    for row in state.values():
                        if (row.get('state')!='registration-consent' or row['registration_ref']==plan['registration_ref']
                                or row['acceptance_ref']==plan['acceptance_ref']):raise ValueError()
                    authorize();return event
                self.journal._append(append)
            result={'registration_ref':plan['registration_ref'],'revision':1,'policy_version':POLICY_VERSION,
                    'policy_digest':POLICY_DIGEST,'accepted':True,'bootstrap_expires_at':event['bootstrap_expires_at'],
                    'risk_version':RISK_VERSION,'risk_digest':RISK_DIGEST,'risk_accepted':True,
                    'session_issued':False,'can_transact':False,'fee_collection_enabled':False}
            authorize()
            if self.journal.current(event['request_id'])!=event:raise ValueError()
            self.authority.finish(operation,result_digest=digest(event) if plan['action']=='accept' else digest(result))
            committed=digest(event) if plan['action']=='accept' else digest(result)
            authorize()
            if self.journal.current(event['request_id'])!=event:raise ValueError()
            return result
        except Exception:
            try:self.authority.finish(operation)
            except Exception:pass
            raise CustodyDenied('REGISTRATION_CONSENT_DENIED_OR_UNCERTAIN') from None


class RegistrationConsentEvidence:
    def __init__(self, *, consent, other_verifier=None):self.consent,self.other=consent,other_verifier
    def verify(self, *, action, subject, registration_ref, evidence, previous_status, now, authorize):
        if action!='begin':
            return self.other is not None and self.other.verify(action=action,subject=subject,
                registration_ref=registration_ref,evidence=evidence,previous_status=previous_status,now=now,authorize=authorize) is True
        if (previous_status is not None or type(evidence) is not dict
                or set(evidence)!={'consent_revision','consent_operation_id'}):return False
        return self.consent.verified_for_registration(subject=subject,registration_ref=registration_ref,
            revision=evidence['consent_revision'],operation_id=evidence['consent_operation_id'],authorize=authorize)
