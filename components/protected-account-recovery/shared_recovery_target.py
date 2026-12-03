"""Explicit cross-account recovery adapter; no session, key export or fund unlock.

Must run in the approved protected host. Providers have no accepting defaults.
Account and wallet commits are not atomic; uncertain outcomes require separate
reconciliation, never an automatic retry of a spent grant/root operation.
"""
from copy import deepcopy
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from threading import Lock
from imortal_custody.common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from imortal_custody.account_devices import (ProtectedAccountDevices,
    replace_account_memberships_for_recovery, next_account_authorization_epoch)
from shared_recovery_authorization import ProtectedSharedRecoveryAuthorization
from I_Mortal_shared_recovery_public_grant import snapshot_shared_recovery_grant


class ProtectedSharedRecoveryTarget:
    def __init__(self, *, accounts, authorization, current_target_binding, require_wallet_recovery, require_current_shared_authority):
        try:
            if type(accounts) is not ProtectedAccountDevices or type(authorization) is not ProtectedSharedRecoveryAuthorization:raise ValueError()
            if not all(callable(p) for p in (current_target_binding,require_wallet_recovery,require_current_shared_authority)):raise ValueError()
            journals=(accounts.journal,accounts.registry.journal,accounts.authority.journal,authorization.journal)
            if len({j.stream for j in journals})!=4 or len({str(j.path.resolve()) for j in journals})!=4:raise ValueError()
            self.accounts,self.authorization=accounts,authorization
            self.binding,self.wallet=current_target_binding,require_wallet_recovery
            self.shared_current=require_current_shared_authority
            self._methods()
            self._admission=Lock();self._pins=self._objects()
        except Exception:raise CustodyDenied('PROTECTED_SHARED_TARGET_COMPOSITION_REQUIRED') from None

    def __repr__(self):return 'ProtectedSharedRecoveryTarget [no-session-or-funds-authority]'

    def _objects(self):
        a=self.accounts
        return (a,self.authorization,self.binding,self.wallet,self.shared_current,a.journal,a.authority,a.registry,
                a.registry.journal,a.codec,a.identity,a.resolve_scope,a.clock,a.policy,self._admission)

    def _methods(self):
        for obj,name,owner in ((self.authorization,'consume',ProtectedSharedRecoveryAuthorization),
                               (self.accounts,'_load',ProtectedAccountDevices),(self.accounts,'_device',ProtectedAccountDevices)):
            method=getattr(obj,name)
            if getattr(method,'__self__',None) is not obj or getattr(method,'__func__',None) is not getattr(owner,name):raise ValueError()

    @staticmethod
    def describe(*, subject, target_account_ref, target_registration_ref, target_device_ref,
                 relationship_ref, wallet_ref, shared_policy_digest, revision, intent_ref,
                 evidence_ref, action, pending, account_policy_digest):
        if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise CustodyDenied('SHARED_TARGET_SUBJECT_REQUIRED')
        for value in (*subject.values(),target_account_ref,target_registration_ref,target_device_ref,
                      relationship_ref,wallet_ref,shared_policy_digest,intent_ref,evidence_ref,account_policy_digest):hex_digest(value)
        if subject['account_ref']==target_account_ref or subject['device_ref']==target_device_ref:raise CustodyDenied('DISTINCT_SHARED_TARGET_REQUIRED')
        if action not in {'request-recovery','complete-recovery'} or type(revision) is not int or not 1<=revision<2**63:raise CustodyDenied('SHARED_TARGET_ACTION_REQUIRED')
        if type(pending) is not dict or set(pending)!={'request_ref','requested_at','not_before','expires_at'}:raise CustodyDenied('SHARED_TARGET_PENDING_REQUIRED')
        hex_digest(pending['request_ref'])
        if any(type(pending[k]) is not int for k in ('requested_at','not_before','expires_at')) or not 0<=pending['requested_at']<pending['not_before']<pending['expires_at']<2**63:raise CustodyDenied('SHARED_TARGET_PENDING_REQUIRED')
        return dict(protocol='imortal-shared-target-recovery-v1',subject_digest=digest(subject),
                    target_account_ref=target_account_ref,target_registration_ref=target_registration_ref,
                    target_device_ref=target_device_ref,relationship_ref=relationship_ref,wallet_ref=wallet_ref,
                    shared_policy_digest=shared_policy_digest,revision=revision,intent_ref=intent_ref,
                    evidence_ref=evidence_ref,action=action,pending=deepcopy(pending),account_policy_digest=account_policy_digest)

    def apply(self, *, plan, challenge, root_receipt, target_signature):
        require_accepted_treasury_jit_signing()
        admission=self._admission
        if not admission.acquire(blocking=False):raise CustodyDenied('SHARED_TARGET_OPERATION_IN_PROGRESS')
        operation=None;committed=None
        try:
            pins=self._pins
            def ports_current():
                if type(pins) is not tuple or len(pins)!=15 or self._pins is not pins:raise ValueError()
                objects=self._objects()
                if type(objects) is not tuple or len(objects)!=15 or any(a is not b for a,b in zip(pins,objects)):raise ValueError()
            ports_current()
            self._methods()
            ports_current()
            plan,challenge,root_receipt=snapshot_public_json([plan,challenge,root_receipt])
            subject=challenge['scope']['subject']
            names=('target_account_ref','target_registration_ref','target_device_ref','relationship_ref','wallet_ref',
                   'shared_policy_digest','revision','intent_ref','evidence_ref','action','pending','account_policy_digest')
            if plan!=self.describe(subject=subject,**{k:plan[k] for k in names}) or challenge['scope']['operation']!='record.write':raise ValueError()
            a=self.accounts;pending=plan['pending'];target=plan['target_device_ref'];registration=plan['target_registration_ref']
            if plan['account_policy_digest']!=a.policy or pending['not_before']-pending['requested_at']!=self.authorization.delay:raise ValueError()
            operation=a.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
            observed=-1
            def authorize():
                nonlocal observed
                ports_current()
                self._methods()
                ports_current()
                if committed is None:a.authority.revalidate(operation)
                else:a.authority.revalidate_completed(operation,result_digest=committed)
                ports_current()
                now=a.clock()
                ports_current()
                if type(now) is not int or not max(0,observed)<=now<2**63:raise ValueError()
                observed=now
            authorize();old,value=a._load(plan['target_account_ref'])
            if value is None or value['registration_ref']!=registration or plan['revision']!=value['revision']+1:raise ValueError()
            if observed<value['updated_at'] or target in value['devices'] or len(value['devices'])>=32:raise ValueError()
            if plan['action']=='complete-recovery' and value['authorization_epoch']>=2**63-1:raise ValueError()
            target_subject={**subject,'account_ref':plan['target_account_ref'],'device_ref':target}
            destination=a._device(target_subject,registration,target,authorize)
            if any(row['fingerprint']==destination['public_key_fingerprint'] for row in value['devices'].values()):raise ValueError()
            a._proof(destination,a.proof_message(plan,challenge,'target'),target_signature)
            def read_binding():
                result=snapshot_public_json(self.binding(subject=deepcopy(target_subject),registration_ref=registration,authorize=authorize))
                authorize()
                if type(result) is not dict or set(result)!={'device_ref','fingerprint','host_ref','revision'}:raise ValueError()
                for k in ('device_ref','fingerprint','host_ref'):hex_digest(result[k])
                if type(result['revision']) is not int or result['device_ref']!=target or result['fingerprint']!=destination['public_key_fingerprint'] or result['revision']!=destination['revision']:raise ValueError()
                return deepcopy(result)
            binding=read_binding()
            expected_pending={'target_device_ref':target,'fingerprint':binding['fingerprint'],
                              'request_ref':pending['request_ref'],'not_before':pending['not_before'],'expires_at':pending['expires_at']}
            if plan['action']=='request-recovery':
                if pending['request_ref']!=plan['intent_ref'] or not pending['requested_at']<=observed<pending['not_before']:raise ValueError()
                if value['pending'] is not None and observed<value['pending']['expires_at']:raise ValueError()
            elif value['pending']!=expected_pending or not pending['not_before']<=observed<pending['expires_at']:raise ValueError()
            wallet_checked=False
            expected_wallet={'protocol':'imortal-shared-target-wallet-evidence-v1','account_ref':plan['target_account_ref'],
                'wallet_ref':plan['wallet_ref'],'shared_policy_digest':plan['shared_policy_digest'],
                'request_ref':pending['request_ref'],'action':plan['action'],'funds_frozen':True,
                'target_device_ref':target,'target_key_fingerprint':binding['fingerprint'],
                'finality_verified':True,'withdrawal_threshold':2,'other_participants_preserved':True,
                'old_owner_revoked':plan['action']=='complete-recovery',
                'old_delegated_authority_revoked':plan['action']=='complete-recovery'}
            def shared_check():
                if self.shared_current(subject=deepcopy(subject),target_account_ref=plan['target_account_ref'],
                        target_registration_ref=registration,relationship_ref=plan['relationship_ref'],wallet_ref=plan['wallet_ref'],
                        shared_policy_digest=plan['shared_policy_digest'],evidence_ref=plan['evidence_ref'],plan_digest=digest(plan),action=plan['action'],authorize=authorize) is not None:raise ValueError()
                authorize()
            def current():
                authorize()
                if a.identity.is_enabled(subject=deepcopy(target_subject),registration_ref=registration,authorize=authorize) is not True:raise ValueError()
                if read_binding()!=binding:raise ValueError()
                if a.registry.journal.current(destination['request_id'])!=destination:raise ValueError()
                if not a.registry.verified_for_registration(subject=deepcopy(target_subject),registration_ref=registration,
                        revision=destination['revision'],operation_id=destination['operation_id'],authorize=authorize):raise ValueError()
                authorize()
                if not pending['requested_at']<=observed<pending['expires_at']:raise ValueError()
                if plan['action']=='complete-recovery' and observed<pending['not_before']:raise ValueError()
                if plan['action']=='request-recovery' and observed>=pending['not_before']:raise ValueError()
                shared_check()
                if wallet_checked:
                    # READ-ONLY proof revalidation; this provider must never
                    # submit or retry wallet transactions during these checks.
                    wallet=snapshot_public_json(self.wallet(plan=deepcopy(plan),replacement=deepcopy(binding),authorize=authorize))
                    if type(wallet) is not dict or canonical(wallet)!=canonical(expected_wallet):raise ValueError()
                    authorize();shared_check()
                    if read_binding()!=binding or a.registry.journal.current(destination['request_id'])!=destination:raise ValueError()
            current()
            stored=snapshot_shared_recovery_grant(self.authorization.read(evidence_ref=plan['evidence_ref'],authorize=authorize));authorize()
            if type(stored) is not dict or set(stored)!={'payload','signature'} or type(stored['payload']) is not dict:raise ValueError()
            if any(stored['payload'].get(k)!=v for k,v in {'grant_ref':plan['evidence_ref'],'wallet_ref':plan['wallet_ref'],
                    'policy_digest':plan['shared_policy_digest'],'plan_digest':digest(plan)}.items()):raise ValueError()
            grant=self.authorization.consume(subject=subject,target_account_ref=plan['target_account_ref'],
                target_registration_ref=registration,replacement=binding,pending=pending,relationship_ref=plan['relationship_ref'],
                action=plan['action'],plan_digest=digest(plan),evidence_ref=plan['evidence_ref'],authorize=authorize)
            expected={'protocol':'imortal-shared-recovery-consumption-v1','authorization_ref':plan['evidence_ref'],
                      'request_ref':pending['request_ref'],'affected_account_ref':plan['target_account_ref'],
                      'helper_account_ref':subject['account_ref'],'session_issued':False,'can_transact':False}
            if type(grant) is not dict or grant!=expected:raise ValueError()
            wallet_checked=True
            current()
            value['pending']=expected_pending if plan['action']=='request-recovery' else None
            value['wallet_recovery_required']=True
            if plan['action']=='complete-recovery':
                value['devices']=replace_account_memberships_for_recovery(
                    value['devices'], target_device_ref=target,
                    target_fingerprint=binding['fingerprint'],
                    target_registry_revision=binding['revision'])
                value['owner_device_ref']=target
                value['authorization_epoch']=next_account_authorization_epoch(value['authorization_epoch'])
            value['revision']=plan['revision'];value['updated_at']=observed
            envelope=a.codec.seal(a._scope(plan['target_account_ref'],value['revision']),value)
            event={'request_id':a.slot(plan['target_account_ref']),'state':'account-devices','revision':value['revision'],
                   'operation_id':operation['request_id'],'envelope':envelope}
            def append(rows):
                current()
                if rows.get(event['request_id'])!=old:raise ValueError()
                return event
            a.journal._append(append);authorize();a.authority.finish(operation,result_digest=digest(event));committed=digest(event)
            current()
            if a.journal.current(event['request_id'])!=event:raise ValueError()
            return {'protocol':'imortal-shared-target-account-result-v1','account_ref':plan['target_account_ref'],
                    'revision':value['revision'],'authorization_epoch':value['authorization_epoch'],'action':plan['action'],
                    'recovery_pending':value['pending'] is not None,'session_issued':False,'can_transact':False,
                    'wallet_recovery_required':True,'funds_unlock_authorized':False}
        except Exception:
            if operation is not None and committed is None:
                try:self.accounts.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('SHARED_TARGET_DENIED_OR_UNCERTAIN') from None
        finally:admission.release()
