"""Root-authorized account signing pause, with rollback-checked durable state.

Defense in depth above signing, never a spending authorization or independent
replacement for the original root/HSM ACL. Default/uncommitted state denies.
Existing on-chain transactions and already released signatures are not revoked.
"""
from copy import deepcopy
from dataclasses import dataclass
from weakref import WeakKeyDictionary
from .common import CustodyDenied, digest, hex_digest


@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _SigningSafetyLease:
    request_id: str
    account_ref: str
    policy_digest: str
    revision: int


class OperationalSafetyState:
    def __init__(self, *, journal, authority, incident_authority, policy_digest, clock):
        self.journal=journal;self.authority=authority;self.incidents=incident_authority
        self.policy=hex_digest(policy_digest);self.clock=clock
        self._last=-1;self._leases=WeakKeyDictionary()

    def _now(self):
        try:
            now=self.clock()
            if type(now)is not int or not 0<=now<2**63 or now<self._last:raise ValueError()
            self._last=now;return now
        except Exception:raise CustodyDenied('SAFETY_TRUSTED_TIME_REQUIRED') from None

    @staticmethod
    def _subject(subject):
        if type(subject)is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('EXACT_SAFETY_SUBJECT_REQUIRED')
        for v in subject.values():hex_digest(v)
        return deepcopy(subject)

    def _slot(self,account):
        return digest({'protocol':'imortal-account-safety-slot-v1','account_ref':hex_digest(account),'policy_digest':self.policy})

    def describe(self, *, subject, action, revision, reason, intent_ref):
        subject=self._subject(subject);hex_digest(intent_ref)
        if (action not in ('pause','resume') or type(revision)is not int or not 1<=revision<2**63
                or reason not in ('user-request','incident-response','recovery-reviewed','initial-enrollment')):
            raise CustodyDenied('INVALID_SAFETY_OPERATION')
        return {'protocol':'imortal-account-safety-operation-v1','subject_digest':digest(subject),
                'account_ref':subject['account_ref'],'policy_digest':self.policy,'action':action,
                'revision':revision,'reason':reason,'intent_ref':intent_ref}

    def _load(self,account):
        event=self.journal.current(self._slot(account))
        if event is None:return None
        try:
            operation=self.authority.journal.current(event['operation_id'])
            if (event['state']!='account-signing-safety' or event['account_ref']!=account
                    or event['policy_digest']!=self.policy or type(event['revision'])is not int
                    or type(event['paused'])is not bool or not operation
                    or operation['state']!='signed' or operation['signature_digest']!=digest(event)):
                raise ValueError()
            return event
        except Exception:raise CustodyDenied('SAFETY_STATE_UNCERTAIN') from None

    def _clear(self,account):
        now=self._now()
        if self.incidents is None or self.incidents.is_clear(account,self.policy,now)is not True:
            raise CustodyDenied('SAFETY_INCIDENT_HALT_OR_UNKNOWN')
        self._now()

    def apply(self, *, plan, challenge, root_receipt):
        try:
            plan,challenge,root_receipt=deepcopy((plan,challenge,root_receipt))
            subject=self._subject(challenge['scope']['subject'])
            expected=self.describe(subject=subject,action=plan['action'],revision=plan['revision'],
                                   reason=plan['reason'],intent_ref=plan['intent_ref'])
            if plan!=expected or challenge['scope']['operation']!='safety.'+plan['action']:raise ValueError()
        except Exception:raise CustodyDenied('SAFETY_ROOT_AUTHORIZATION_REQUIRED') from None
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(expected))
        try:
            old=self._load(plan['account_ref']);now=self._now()
            if (old is None and plan['revision']!=1) or (old is not None and
                    (plan['revision']!=old['revision']+1 or now<old['updated_at'])):
                raise ValueError()
            if plan['action']=='resume':self._clear(plan['account_ref'])
            if self.authority.revalidate(operation)is not True:raise ValueError()
            event={'request_id':self._slot(plan['account_ref']),'request_digest':digest(plan),
                   'state':'account-signing-safety','account_ref':plan['account_ref'],
                   'policy_digest':self.policy,'revision':plan['revision'],
                   'paused':plan['action']=='pause','reason':plan['reason'],
                   'updated_at':self._now(),'operation_id':operation['request_id']}
            def append(state):
                if state.get(event['request_id'])!=old or self.authority.revalidate(operation)is not True:raise ValueError()
                if plan['action']=='resume':self._clear(plan['account_ref'])
                return event
            self.journal._append(append)
            if plan['action']=='resume':self._clear(plan['account_ref'])
            self.authority.finish(operation,result_digest=digest(event))
            if self._load(plan['account_ref'])!=event:raise ValueError()
            return {'account_ref':plan['account_ref'],'revision':plan['revision'],'paused':event['paused']}
        except Exception:
            try:self.authority.finish(operation)
            except Exception:pass
            raise CustodyDenied('SAFETY_CONTROL_DENIED_OR_UNCERTAIN') from None

    def acquire(self,subject,*,policy_digest,request_id):
        try:
            subject=self._subject(subject);hex_digest(request_id)
            if hex_digest(policy_digest)!=self.policy:raise ValueError()
            event=self._load(subject['account_ref'])
            if not event or event['paused'] or self._now()<event['updated_at']:raise ValueError()
            self._clear(subject['account_ref'])
            if self._load(subject['account_ref'])!=event:raise ValueError()
            lease=_SigningSafetyLease(request_id,subject['account_ref'],self.policy,event['revision'])
            self._leases[lease]=deepcopy(event)
            return lease
        except Exception:raise CustodyDenied('SIGNING_SAFETY_NOT_ACTIVE') from None

    def revalidate(self,lease):
        try:
            expected=self._leases.get(lease)
            if expected is None or lease.policy_digest!=self.policy:raise ValueError()
            current=self._load(lease.account_ref)
            if current!=expected or current['paused'] or self._now()<current['updated_at']:raise ValueError()
            self._clear(lease.account_ref)
            if self._load(lease.account_ref)!=expected:raise ValueError()
            return True
        except Exception:raise CustodyDenied('SIGNING_SAFETY_PAUSED_CHANGED_OR_UNCERTAIN') from None
