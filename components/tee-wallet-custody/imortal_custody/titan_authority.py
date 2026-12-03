"""Request-owned root/SNP authorization for exact mailbox registry operations.

Not an operator login service or TLS listener. Actor pins must come from reviewed
deployment policy, never from a mailbox request or the user's app session.
"""
from copy import deepcopy
from dataclasses import asdict
from types import MappingProxyType
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .private_records import RecordScope, snapshot_record_scope
from .registration_tee import RegistrationTeeAuthority
from .titan_email import HOST, PORT, NO_REPLY
from .titan_admission import ProtectedTitanMailboxAdmission, completion_digest

ACTIONS=MappingProxyType({'enroll':'record.write','revoke':'record.write','release':'record.read'})


def actor_policy_digest(root_policy, actors):
    hex_digest(root_policy)
    if type(actors) is not dict or set(actors)!=set(ACTIONS):raise ValueError()
    for value in actors.values():hex_digest(value)
    if actors['release'] in (actors['enroll'],actors['revoke']):raise ValueError()
    return digest(dict(protocol='imortal-mail-actor-policy-v1',root_policy=root_policy,actors=actors))


def describe(*,request,scope,action,intent_ref,actor_policy,admission_digest=None):
    request=snapshot_public_json(request)
    scope=snapshot_record_scope(scope)
    refs=snapshot_public_json(dict(action=action,intent_ref=intent_ref,
                                  actor_policy=actor_policy,admission_digest=admission_digest))
    action,intent_ref,actor_policy,admission_digest=(refs[k] for k in
        ('action','intent_ref','actor_policy','admission_digest'))
    if type(action) is not str:raise CustodyDenied('EXACT_MAIL_AUTHORIZATION_PLAN_REQUIRED')
    if (type(request) is not dict or set(request)!={'credential_ref','host','port','sender','purpose'}
            or request['host']!=HOST or type(request['port']) is not int or request['port']!=PORT
            or request['sender']!=NO_REPLY or request['purpose']!='verification-mailbox'
            or action not in ACTIONS or type(scope) is not RecordScope or scope.purpose!='connection'):
        raise CustodyDenied('EXACT_MAIL_AUTHORIZATION_PLAN_REQUIRED')
    scope.validate();hex_digest(request['credential_ref']);hex_digest(intent_ref);hex_digest(actor_policy)
    if admission_digest is not None:
        hex_digest(admission_digest)
        if action!='enroll':raise CustodyDenied('ENROLLMENT_RECONCILIATION_ONLY')
    return dict(protocol='imortal-mail-root-plan-v2',request=deepcopy(request),scope=asdict(scope),
                action=action,intent_ref=intent_ref,actor_policy_digest=actor_policy,admission_digest=admission_digest)


class ProtectedTitanRootAuthorization:
    def __init__(self,*,authority,actors,actor_policy,plan,challenge,root_receipt,admission):
        self._operation=None;self._closed=False;self._completion=None
        try:
            if (type(authority) is not RegistrationTeeAuthority
                    or type(admission) is not ProtectedTitanMailboxAdmission
                    or admission.root is not authority.journal):raise ValueError()
            admission._profile()
            actors=deepcopy(actors);plan=deepcopy(plan);challenge=deepcopy(challenge)
            if actor_policy_digest(authority.policy,actors)!=hex_digest(actor_policy):raise ValueError()
            scope=RecordScope(**plan['scope'])
            expected=describe(request=plan['request'],scope=scope,action=plan['action'],
                              intent_ref=plan['intent_ref'],actor_policy=actor_policy,admission_digest=plan['admission_digest'])
            subject=challenge['scope']['subject']
            if (plan!=expected or digest(subject)!=actors[plan['action']]
                    or challenge['scope']['operation']!=ACTIONS[plan['action']]):raise ValueError()
            self._authority,self._plan,self._scope,self._actors=authority,plan,scope,actors
            self._actor_policy=actor_policy
            self._admission=admission
            self._admission_pins=(admission,admission.snapshot,admission.publish,admission.validate)
            self._pins=(authority,authority.consume,authority.revalidate,authority.finish,authority.revalidate_completed)
            self._plan_hash=digest(plan)
            self._operation=authority.consume(challenge,deepcopy(root_receipt),resource_digest=self._plan_hash)
            self._current()
        except Exception:
            if self._operation is not None:
                try:authority.finish(self._operation)
                except Exception:pass
            raise CustodyDenied('SIGNED_ATTESTED_MAIL_AUTHORIZATION_REQUIRED') from None

    def _profile(self):
        authority=self._authority
        if (authority is not self._pins[0]
                or (authority.consume,authority.revalidate,authority.finish,authority.revalidate_completed)!=self._pins[1:]
                or digest(self._plan)!=self._plan_hash
                or type(self._scope) is not RecordScope or asdict(self._scope)!=self._plan['scope']
                or self._operation['resource_digest']!=self._plan_hash
                or self._plan['actor_policy_digest']!=self._actor_policy
                or actor_policy_digest(authority.policy,self._actors)!=self._actor_policy
                or self._admission is not self._admission_pins[0]
                or (self._admission.snapshot,self._admission.publish,self._admission.validate)!=self._admission_pins[1:]
                or self._admission.root is not authority.journal):raise ValueError()
        self._admission._profile()

    def _current(self):
        if self._closed:raise ValueError()
        self._profile()
        if self._authority.revalidate(self._operation) is not True:raise ValueError()
        if self._plan['action']=='release':
            self._admission.validate(request=self._plan['request'],scope=self._scope,
                root_policy=self._authority.policy,actors=self._actors)
            if self._authority.revalidate(self._operation) is not True:raise ValueError()
        return True

    def authorize_mailbox(self,*,request,scope,operation):
        try:
            self._current()
            if (self._plan['admission_digest'] is not None or request!=self._plan['request'] or type(scope) is not RecordScope
                    or scope!=self._scope or operation!=self._plan['action']):raise ValueError()
            self._current();return True
        except Exception:raise CustodyDenied('EXACT_CURRENT_MAIL_AUTHORIZATION_REQUIRED') from None

    @property
    def completion_evidence(self):
        """Public recovery metadata only; never a new authorization capability."""
        return deepcopy(self._completion)

    def finish(self):
        """Complete enrollment before admission; uncertainty never enables release."""
        try:
            self._current()
            if self._plan['admission_digest'] is not None:raise ValueError()
            if self._plan['action']=='enroll':
                commit=dict(plan=deepcopy(self._plan),root_scope=deepcopy(self._operation['scope']),
                    root_request_id=self._operation['request_id'],root_stream=self._authority.journal.stream,
                    snapshot=self._admission.snapshot(self._plan['request'],self._scope))
                result=completion_digest(commit)
                self._completion=deepcopy(commit)
                self._authority.finish(self._operation,result_digest=result)
                self._closed=True
                def completed():
                    self._profile()
                    return self._authority.revalidate_completed(self._operation,result_digest=result)
                self._admission.publish(request=self._plan['request'],scope=self._scope,commit=commit,
                    root_policy=self._authority.policy,actors=self._actors,authorize=completed)
                return deepcopy(commit)
            self._authority.finish(self._operation,result_digest=digest(dict(
                protocol='imortal-mail-authorization-completed-v1',plan_digest=self._plan_hash)))
            self._closed=True
        except Exception:
            self.abort()
            raise CustodyDenied('MAIL_AUTHORIZATION_COMPLETION_UNCERTAIN') from None

    def reconcile(self,commit):
        """Fresh exact operator grant may publish a prior completed enrollment."""
        try:
            commit=deepcopy(commit);self._current()
            if self._plan['action']!='enroll' or self._plan['admission_digest']!=digest(commit):raise ValueError()
            self._admission.publish(request=self._plan['request'],scope=self._scope,commit=commit,
                root_policy=self._authority.policy,actors=self._actors,authorize=self._current)
            self._current()
            self._authority.finish(self._operation,result_digest=digest(dict(
                protocol='imortal-mail-admission-reconciled-v1',plan_digest=self._plan_hash,commit_digest=digest(commit))))
            self._closed=True
            return True
        except Exception:
            self.abort()
            raise CustodyDenied('MAIL_ADMISSION_RECONCILIATION_DENIED_OR_UNCERTAIN') from None

    def abort(self):
        if not self._closed:
            self._closed=True
            try:self._authority.finish(self._operation)
            except Exception:pass
