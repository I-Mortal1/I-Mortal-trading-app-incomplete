"""Root/SNP-authorized SQL session persistence; no token delivery or login route.

SQL changes are bracketed by independently anchored pending/committed records.
Ambiguity denies; there is no automatic replay, checkpoint repair or fallback.
"""
from copy import deepcopy
from dataclasses import asdict
from .authentication_login_write_guard import InitialLoginWriteGuard
from .common import CustodyDenied,digest,hex_digest,snapshot_public_json
from .registration_tee import RegistrationTeeAuthority
from .auth_persistence import ProtectedAuthPersistence
from .session_postgres import SessionCiphertextPostgresRepository
from .session_store import ProtectedSessionStore
from .session_policy import SessionPolicy
from .private_records import RecordScope, snapshot_record_scope


class ProtectedSqlSessionStore:
    slot=staticmethod(ProtectedSessionStore.slot)

    def __init__(self, *, authority, repository, journal, accounts, account_scope,
                 subject, resolve_scope, policy, maximum_sessions, clock):
        account_scope=snapshot_record_scope(account_scope)
        if (type(authority) is not RegistrationTeeAuthority or type(repository) is not SessionCiphertextPostgresRepository
                or type(accounts) is not ProtectedAuthPersistence or type(policy) is not SessionPolicy
                or type(account_scope) is not RecordScope or account_scope.purpose!='profile'
                or type(maximum_sessions) is not int or not 1<=maximum_sessions<=64
                or not callable(resolve_scope) or not callable(clock)
                or accounts.authority.journal is not authority.journal
                or (accounts.authority.policy,accounts.authority._verifier.image,accounts.authority._verifier.channel)!=
                   (authority.policy,authority._verifier.image,authority._verifier.channel)
                or len({journal.stream,accounts.journal.stream,authority.journal.stream})!=3):
            raise CustodyDenied('PROTECTED_SQL_SESSION_COMPOSITION_REQUIRED')
        repository._subject(subject);account_scope.validate()
        self.authority,self.repository,self.journal=authority,repository,journal
        self.accounts,self.account_scope,self.subject=accounts,account_scope,deepcopy(subject)
        self.resolve_scope,self.policy,self.maximum_sessions,self.clock=resolve_scope,policy,maximum_sessions,clock
        self.codec=repository.codec;self._last=-1

    def _now(self):
        now=self.clock()
        if type(now) is not int or not max(0,self._last)<=now<2**63:raise CustodyDenied('SESSION_CLOCK_DENIED')
        self._last=now;return now

    def _account(self):
        return self.accounts._current(self.subject['account_ref'],self.account_scope)

    def _scope(self,session_ref,revision):
        if session_ref!=self.subject['session_ref']:raise CustodyDenied('SESSION_SUBJECT_REQUIRED')
        scope=self.resolve_scope(session_ref,revision)
        self.repository._scope(scope)
        if scope.revision!=revision or scope.tenant_ref!=self.account_scope.tenant_ref:
            raise CustodyDenied('INVALID_SESSION_RECORD_SCOPE')
        return scope

    def _event(self,session_ref):
        hex_digest(session_ref)
        if session_ref!=self.subject['session_ref']:raise CustodyDenied('SESSION_SUBJECT_REQUIRED')
        event=self.journal.current(self.slot(session_ref))
        if event is None:return None
        if (event.get('state')!='sql-session-committed' or event.get('subject_digest')!=digest(self.subject)
                or event.get('account_commit_digest')!=digest(self._account())):
            raise CustodyDenied('SQL_SESSION_NOT_CURRENT')
        root=self.authority.journal.current(event['operation_id'])
        if not root or root.get('state')!='signed' or root.get('signature_digest')!=digest(event):
            raise CustodyDenied('SQL_SESSION_COMMIT_UNCERTAIN')
        return event

    def _load(self,session_ref):
        account=self._account();event=self._event(session_ref)
        if event is None:return None,None
        scope=self._scope(session_ref,event['revision'])
        if event['scope']!=asdict(scope):raise CustodyDenied('SQL_SESSION_SCOPE_DENIED')
        state=self.repository.read(scope=scope,subject=self.subject,account_revision=self.account_scope.revision,
                                   expected_envelope_digest=event['envelope_digest'])
        if self._account()!=account or self._event(session_ref)!=event:raise CustodyDenied('SQL_SESSION_NOT_CURRENT')
        return event,state

    def is_current(self,event):
        latest,_=self._load(self.subject['session_ref'])
        return latest==event

    def write_plan(self, *, state, previous, intent_ref):
        base=ProtectedSessionStore.write_plan(state=state,previous=previous,intent_ref=intent_ref)
        if any(getattr(state.binding,k)!=v for k,v in self.subject.items()):raise CustodyDenied('SESSION_SUBJECT_REQUIRED')
        return {**base,'protocol':'imortal-sql-session-write-v1','subject_digest':digest(self.subject),
                'scope':asdict(self._scope(state.binding.session_ref,state.revision)),
                'account_commit_digest':digest(self._account()),'account_revision':self.account_scope.revision,
                'policy_digest':self.policy.fingerprint,'maximum_sessions':self.maximum_sessions}

    def save(self, *, state, previous, intent_ref, challenge, root_receipt):
        return self._save(state=state, previous=previous, intent_ref=intent_ref,
                          challenge=challenge, root_receipt=root_receipt, guard=None)

    def save_initial_login(self, *, state, intent_ref, challenge, root_receipt, guard):
        if type(guard) is not InitialLoginWriteGuard:
            raise CustodyDenied('INITIAL_LOGIN_WRITE_GUARD_REQUIRED')
        return self._save(state=state, previous=None, intent_ref=intent_ref,
                          challenge=challenge, root_receipt=root_receipt, guard=guard)

    def _save(self, *, state, previous, intent_ref, challenge, root_receipt, guard):
        if guard is not None:
            challenge, root_receipt = snapshot_public_json([challenge, root_receipt])
        plan=self.write_plan(state=state,previous=previous,intent_ref=intent_ref)
        if challenge['scope']['subject']!=self.subject or challenge['scope']['operation']!='record.write':
            raise CustodyDenied('SESSION_ROOT_SCOPE_REQUIRED')
        if guard is not None:
            InitialLoginWriteGuard.revalidate(guard, plan=plan, challenge=challenge)
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        completed=None
        try:
            def current():
                if completed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=completed)
                if digest(self._account())!=plan['account_commit_digest']:raise CustodyDenied('SESSION_ACCOUNT_CHANGED')
                if guard is not None:
                    InitialLoginWriteGuard.revalidate(guard, plan=plan, challenge=challenge)
            current();old,loaded=self._load(self.subject['session_ref'])
            if loaded!=previous:raise CustodyDenied('SESSION_COMPARE_AND_SWAP_CONFLICT')
            pending={'request_id':self.slot(self.subject['session_ref']),'state':'sql-session-pending',
                     'operation_id':operation['request_id'],'subject_digest':digest(self.subject),
                     'account_commit_digest':plan['account_commit_digest'],'scope':plan['scope'],
                     'revision':state.revision,'plan_digest':digest(plan)}
            def reserve(rows):
                if rows.get(pending['request_id'])!=old:raise CustodyDenied('SESSION_COMPARE_AND_SWAP_CONFLICT')
                current();return pending
            self.journal._append(reserve);current()
            if self.journal.current(pending['request_id'])!=pending:raise CustodyDenied('SQL_SESSION_NOT_CURRENT')
            write_scope=self._scope(self.subject['session_ref'],state.revision)
            if asdict(write_scope)!=plan['scope']:raise CustodyDenied('SQL_SESSION_SCOPE_DENIED')
            current()
            initial_login_checks = {}
            if guard is not None:
                def check_sql_write():
                    InitialLoginWriteGuard.revalidate(guard, plan=plan, challenge=challenge)
                initial_login_checks['check_initial_login_write'] = check_sql_write
            result=self.repository.save(scope=write_scope,state=state,previous=previous,
                account_revision=self.account_scope.revision,policy=self.policy,now=self._now(),maximum_sessions=self.maximum_sessions,
                operation_ref=operation['request_id'],previous_envelope_digest=old['envelope_digest'] if old else None,
                **initial_login_checks)
            current()
            result=snapshot_public_json(result)
            if (type(result) is not dict or set(result)!={'record_ref','revision','envelope_digest'}
                    or type(result['revision']) is not int or result['revision']!=state.revision
                    or type(result['record_ref']) is not str or result['record_ref']!=plan['scope']['record_ref']):
                raise CustodyDenied('SQL_SESSION_RESULT_DENIED')
            event={**pending,'state':'sql-session-committed','envelope_digest':hex_digest(result['envelope_digest'])}
            def readback():
                if self.repository.verify_committed_write(scope=write_scope,state=state,
                        account_revision=self.account_scope.revision,expected_envelope_digest=event['envelope_digest']) is not True:
                    raise CustodyDenied('SQL_SESSION_READBACK_UNCERTAIN')
                current()
            readback()
            if self.journal.current(pending['request_id'])!=pending:raise CustodyDenied('SQL_SESSION_NOT_CURRENT')
            self.authority.finish(operation,result_digest=digest(event));completed=digest(event);current()
            def finish(rows):
                if rows.get(event['request_id'])!=pending:raise CustodyDenied('SQL_SESSION_NOT_CURRENT')
                current();return event
            self.journal._append(finish);current()
            if self._event(self.subject['session_ref'])!=event:raise CustodyDenied('SQL_SESSION_NOT_CURRENT')
            readback()
            if self._event(self.subject['session_ref'])!=event:raise CustodyDenied('SQL_SESSION_NOT_CURRENT')
            return dict(session_ref=self.subject['session_ref'],revision=state.revision,revoked=state.revoked,session_issued=False,can_transact=False)
        except Exception:
            if completed is None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('SQL_SESSION_WRITE_UNCERTAIN_DO_NOT_RETRY') from None
