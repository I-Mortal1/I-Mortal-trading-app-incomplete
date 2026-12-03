"""Anchored rolling mailbox quota; reservations are spent even on failed delivery.

No recipient/code/credential storage. Pilot accounting, not an HA mail platform.
"""
from .common import CustodyDenied,digest,hex_digest,snapshot_public_json
from .journal import AuthorizationJournal
class ProtectedTitanSendQuota:
    WINDOW=86400
    def __init__(self, *, journal, credential_ref, daily_application_budget, clock):
        try:
            if type(journal) is not AuthorizationJournal or journal.db is None or not callable(clock):raise ValueError()
            hex_digest(credential_ref)
            if type(daily_application_budget) is not int or not 1<=daily_application_budget<=500:raise ValueError()
            self.journal,self.credential,self.budget,self.clock=journal,credential_ref,daily_application_budget,clock
            self.policy=digest({'protocol':'imortal-titan-send-quota-v1','credential_ref':credential_ref,'window':self.WINDOW,'budget':daily_application_budget})
            self._journal,self._clock=journal,clock;self._pins=(self.credential,self.budget,self.WINDOW,self.policy)
        except Exception:raise CustodyDenied('PROTECTED_TITAN_QUOTA_REQUIRED') from None
    def reserve(self, *, credential_ref, challenge_id, now, authorize):
        try:
            if type(credential_ref) is not str or credential_ref!=self.credential or type(challenge_id) is not str or len(challenge_id)!=32 or any(c not in '0123456789abcdef' for c in challenge_id):raise ValueError()
            if type(now) is not int or not 0<=now<2**63-self.WINDOW or not callable(authorize):raise ValueError()
            def current():
                nonlocal now
                if self.journal is not self._journal or self.clock is not self._clock or (self.credential,self.budget,self.WINDOW,self.policy)!=self._pins:raise ValueError()
                if authorize() is False:raise ValueError()
                value=self.clock()
                if type(value) is not int or not now<=value<2**63-self.WINDOW:raise ValueError()
                now=value
            current();slot=digest({'protocol':'imortal-titan-send-reservation-v1','credential_ref':credential_ref,'challenge_id':challenge_id})
            expected=[None]
            def make(rows):
                current()
                if slot in rows:raise ValueError()
                for row in rows.values():
                    if (set(row)!={'request_id','state','policy_digest','reserved_at'} or row['state'] not in ('titan-send-reserved','titan-send-accepted','titan-send-uncertain')
                        or row['policy_digest']!=self.policy or type(row['reserved_at']) is not int or not 0<=row['reserved_at']<=now):raise ValueError()
                if sum(row['reserved_at']>now-self.WINDOW for row in rows.values())>=self.budget:raise ValueError()
                current();expected[0]={'request_id':slot,'state':'titan-send-reserved','policy_digest':self.policy,'reserved_at':now}
                return expected[0]
            event=snapshot_public_json(self.journal._append(make));current()
            if expected[0] is None or type(event) is not dict or event!=expected[0]:raise ValueError()
            if snapshot_public_json(self.journal.current(slot))!=expected[0]:raise ValueError()
            return True
        except Exception:raise CustodyDenied('TITAN_QUOTA_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    def record_outcome(self, *, credential_ref, challenge_id, outcome, authorize):
        """Metadata-only terminal observation, never retry or delivery authority."""
        try:
            if (type(credential_ref) is not str or credential_ref!=self.credential
                    or type(challenge_id) is not str or len(challenge_id)!=32
                    or any(c not in '0123456789abcdef' for c in challenge_id)
                    or type(outcome) is not str or outcome not in ('accepted','uncertain')
                    or not callable(authorize)):
                raise ValueError()
            if (self.journal is not self._journal or self.clock is not self._clock
                    or type(self.credential) is not str or type(self.budget) is not int
                    or type(self.WINDOW) is not int or type(self.policy) is not str
                    or (self.credential,self.budget,self.WINDOW,self.policy)!=self._pins):
                raise ValueError()
            if authorize() is False:raise ValueError()
            slot=digest({'protocol':'imortal-titan-send-reservation-v1',
                         'credential_ref':credential_ref,'challenge_id':challenge_id})
            old=snapshot_public_json(self.journal.current(slot))
            if (type(old) is not dict or set(old)!={'request_id','state','policy_digest','reserved_at'}
                    or old['request_id']!=slot or old['policy_digest']!=self.policy
                    or old['state']!='titan-send-reserved'
                    or type(old['reserved_at']) is not int or not 0<=old['reserved_at']<2**63-self.WINDOW):
                raise ValueError()
            expected={**old,'state':'titan-send-'+outcome}
            transitioned=[False]
            def finish(rows):
                if snapshot_public_json(rows.get(slot))!=old:raise ValueError()
                if authorize() is False:raise ValueError()
                transitioned[0]=True
                return expected
            actual=snapshot_public_json(self.journal._append(finish))
            if not transitioned[0] or actual!=expected or snapshot_public_json(self.journal.current(slot))!=expected:
                raise ValueError()
            if authorize() is False:raise ValueError()
            return True
        except Exception:
            raise CustodyDenied('TITAN_OUTCOME_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    def inspect_outcome(self, *, credential_ref, challenge_id, authorize):
        """Internal protected metadata view; never a resend or login capability."""
        try:
            if (type(credential_ref) is not str or credential_ref!=self.credential
                    or type(challenge_id) is not str or len(challenge_id)!=32
                    or any(c not in '0123456789abcdef' for c in challenge_id)
                    or not callable(authorize)):
                raise ValueError()
            if (self.journal is not self._journal or self.clock is not self._clock
                    or type(self.credential) is not str or type(self.budget) is not int
                    or type(self.WINDOW) is not int or type(self.policy) is not str
                    or (self.credential,self.budget,self.WINDOW,self.policy)!=self._pins):
                raise ValueError()
            if authorize() is False:raise ValueError()
            slot=digest({'protocol':'imortal-titan-send-reservation-v1',
                         'credential_ref':credential_ref,'challenge_id':challenge_id})
            observed=snapshot_public_json(self.journal.current(slot))
            if (type(observed) is not dict or set(observed)!={'request_id','state','policy_digest','reserved_at'}
                    or observed['request_id']!=slot or observed['policy_digest']!=self.policy
                    or observed['state'] not in ('titan-send-reserved','titan-send-accepted','titan-send-uncertain')
                    or type(observed['reserved_at']) is not int or not 0<=observed['reserved_at']<2**63-self.WINDOW):
                raise ValueError()
            if authorize() is False:raise ValueError()
            now=self.clock()
            if type(now) is not int or not observed['reserved_at']<=now<2**63-self.WINDOW:
                raise ValueError()
            if snapshot_public_json(self.journal.current(slot))!=observed:raise ValueError()
            if authorize() is False:raise ValueError()
            return {'protocol':'imortal-titan-send-observation-v1','request_id':slot,
                    'state':'provider-accepted' if observed['state']=='titan-send-accepted' else 'uncertain',
                    'reservation_spent':True,'automatic_retry_allowed':False,'inbox_delivery_verified':False}
        except Exception:
            raise CustodyDenied('TITAN_OUTCOME_OBSERVATION_UNAVAILABLE') from None
