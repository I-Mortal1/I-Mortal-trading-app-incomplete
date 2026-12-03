"""Anchored mailbox admission after a completed enrollment root operation.

Only opaque references, ciphertext/state digests and public root scope are stored.
No listener, approving witness, key release or production bootstrap is supplied.
"""
from copy import deepcopy
from dataclasses import asdict
from .common import CustodyDenied, digest, hex_digest
from .journal import AuthorizationJournal
from .private_records import RecordScope
from .anchored_records import AnchoredPrivateRecordRepository


def completion_digest(commit):
    return digest(dict(protocol='imortal-mail-enrollment-commit-v1',
                       plan_digest=digest(commit['plan']),snapshot=commit['snapshot']))


class ProtectedTitanMailboxAdmission:
    def __init__(self,*,records,registry_journal,journal,root_journal):
        try:
            if type(records) is not AnchoredPrivateRecordRepository:raise ValueError()
            journals=(records.journal,registry_journal,journal,root_journal)
            if (any(type(j) is not AuthorizationJournal or j.db is None for j in journals)
                    or len({j.stream for j in journals})!=4
                    or len({str(j.path.resolve()) for j in journals})!=4):raise ValueError()
            self.records,self.registry,self.journal,self.root=records,registry_journal,journal,root_journal
            self._objects=(records,registry_journal,journal,root_journal,records.journal)
            self._methods=(records._id,records.journal.current,registry_journal.current,
                           journal.current,journal._append,root_journal.current)
        except Exception:raise CustodyDenied('PROTECTED_MAIL_ADMISSION_REQUIRED') from None

    def _profile(self):
        if (any(a is not b for a,b in zip((self.records,self.registry,self.journal,self.root,self.records.journal),self._objects))
                or (self.records._id,self.records.journal.current,self.registry.current,
                    self.journal.current,self.journal._append,self.root.current)!=self._methods):raise ValueError()

    @staticmethod
    def _slot(request):
        return digest(dict(protocol='imortal-mailbox-admission-slot-v1',credential_ref=hex_digest(request['credential_ref'])))

    def snapshot(self,request,scope):
        try:
            self._profile()
            if type(scope) is not RecordScope or type(scope.purpose) is not str or scope.purpose!='connection':raise ValueError()
            scope.validate()
            slot=digest(dict(protocol='imortal-mailbox-registry-slot-v1',credential_ref=hex_digest(request['credential_ref'])))
            registry=self.registry.current(slot)
            record=self.records.journal.current(self.records._id(scope))
            if (type(registry) is not dict or set(registry)!={'request_id','state','binding_digest','scope'}
                    or registry['state']!='mailbox-active' or registry['binding_digest']!=digest(request)
                    or registry['scope']!=asdict(scope) or not record or record.get('state')!='private-record'
                    or record.get('revision')!=scope.revision
                    or record.get('request_digest')!=digest(record.get('envelope'))
                    or any(record['envelope'].get(k)!=getattr(scope,k) for k in ('tenant_ref','record_ref','key_ref','revision'))):raise ValueError()
            if self.registry.current(slot)!=registry or self.records.journal.current(self.records._id(scope))!=record:raise ValueError()
            self._profile()
            return dict(request_digest=digest(request),scope=asdict(scope),
                        registry_event_digest=digest(registry),data_event_digest=digest(record))
        except Exception:raise CustodyDenied('CURRENT_MAIL_ENROLLMENT_STATE_REQUIRED') from None

    def _verify(self,request,scope,commit,root_policy,actors):
        from .titan_authority import describe,actor_policy_digest
        self._profile()
        if type(commit) is not dict or set(commit)!={'plan','root_scope','root_request_id','root_stream','snapshot'}:raise ValueError()
        plan=commit['plan'];root_scope=commit['root_scope']
        expected=describe(request=request,scope=scope,action='enroll',intent_ref=plan['intent_ref'],
                          actor_policy=actor_policy_digest(root_policy,actors))
        if (plan!=expected or commit['root_stream']!=self.root.stream
                or type(root_scope) is not dict or set(root_scope)!={'subject','operation','resource_digest','workload_digest','policy_digest','policy_revision','grant_revision'}
                or root_scope['operation']!='record.write' or root_scope['resource_digest']!=digest(plan)
                or root_scope['policy_digest']!=root_policy or digest(root_scope['subject'])!=actors['enroll']
                or type(root_scope['subject']) is not dict
                or set(root_scope['subject'])!={'account_ref','device_ref','session_ref','grant_ref'}
                or any(type(root_scope[k]) is not int or root_scope[k]<1 for k in ('policy_revision','grant_revision'))):raise ValueError()
        for value in (*root_scope['subject'].values(),root_scope['workload_digest'],commit['root_request_id']):hex_digest(value)
        row=self.root.current(commit['root_request_id'])
        if (not row or row.get('state')!='signed' or row.get('request_digest')!=digest(root_scope)
                or row.get('signature_digest')!=completion_digest(commit)
                or self.snapshot(request,scope)!=commit['snapshot']):raise ValueError()
        if self.root.current(commit['root_request_id'])!=row:raise ValueError()
        self._profile()

    def publish(self,*,request,scope,commit,root_policy,actors,authorize):
        try:
            request,commit,actors=deepcopy((request,commit,actors))
            def current():
                if not callable(authorize) or authorize() is not True:raise ValueError()
                self._verify(request,scope,commit,root_policy,actors)
                if authorize() is not True:raise ValueError()
            current();slot=self._slot(request)
            event=dict(request_id=slot,state='mailbox-admitted',commit=commit)
            old=self.journal.current(slot)
            if old is not None:
                if old!=event:raise ValueError()
                current();return True
            def make(state):
                current()
                if slot in state:raise ValueError()
                return event
            stored=self.journal._append(make);current()
            if self.journal.current(slot)!=stored:raise ValueError()
            return True
        except Exception:raise CustodyDenied('MAIL_ADMISSION_PUBLICATION_DENIED_OR_UNCERTAIN') from None

    def validate(self,*,request,scope,root_policy,actors):
        try:
            self._profile();slot=self._slot(request);event=self.journal.current(slot)
            if type(event) is not dict or set(event)!={'request_id','state','commit'} or event['state']!='mailbox-admitted':raise ValueError()
            self._verify(request,scope,event['commit'],root_policy,actors)
            if self.journal.current(slot)!=event:raise ValueError()
            return True
        except Exception:raise CustodyDenied('COMPLETED_MAIL_ENROLLMENT_ADMISSION_REQUIRED') from None
