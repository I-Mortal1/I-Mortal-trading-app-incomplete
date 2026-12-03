"""Protected initial-session admission and durable preparation, NOT a public issuer.

Only recipient-bound ciphertext can leave via the native handoff method. A
deployed attested transport and acknowledgement/revocation protocol are still
required before activation. Session tokens are not wallet owner keys.
"""
from .authentication_login_write_guard import InitialLoginWriteGuard
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .registration_tee import RegistrationTeeAuthority
from .password_credentials import ProtectedPasswordCredentials
from .account_devices import ProtectedAccountDevices
from .email_verification import ProtectedEmailVerification
from .registration_lifecycle import RegistrationLifecycle
from .session_store import ProtectedSessionStore
from .session_sql_store import ProtectedSqlSessionStore
from .session_policy import SessionPolicy, transition


class ProtectedInitialSession:
    def __init__(self, *, subject, registration_ref, password, members, email, lifecycle,
                 sessions, policy, mfa, clock):
        subject,registration_ref=snapshot_public_json([subject,registration_ref])
        services=(password,members,email,lifecycle,sessions)
        try:
            if (type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}
                    or tuple(type(s) for s in services[:4])!=(ProtectedPasswordCredentials,ProtectedAccountDevices,
                        ProtectedEmailVerification,RegistrationLifecycle)
                    or type(sessions) not in (ProtectedSessionStore,ProtectedSqlSessionStore)
                    or (type(sessions) is ProtectedSqlSessionStore and
                        (sessions.subject!=subject or sessions.policy!=policy or sessions.accounts.journal.stream in
                         {password.journal.stream,members.journal.stream,email.journal.stream,lifecycle.journal.stream}))
                    or any(type(s.authority) is not RegistrationTeeAuthority for s in services)
                    or len({id(s.authority.journal) for s in services})!=1
                    or len({(s.authority.policy,s.authority._verifier.image,s.authority._verifier.channel) for s in services})!=1
                    or len({s.authority.journal.stream for s in services}|{s.journal.stream for s in services})!=6
                    or password.authority is members.authority or password.authority is sessions.authority
                    or members.authority is sessions.authority
                    or type(policy) is not SessionPolicy or not callable(clock)
                    or not callable(getattr(mfa,'verify_login',None))
                    or not callable(getattr(mfa,'is_current_login',None))):raise ValueError()
            for ref in (*subject.values(),registration_ref):hex_digest(ref)
        except Exception:raise CustodyDenied('PROTECTED_INITIAL_SESSION_COMPOSITION_REQUIRED') from None
        self.subject,self.registration=snapshot_public_json(subject),registration_ref
        self.password,self.members,self.email,self.lifecycle,self.sessions=services
        self.policy,self.mfa,self.clock=policy,mfa,clock
        self._phase='new';self._proofs=[];self._token=None;self._state=None
        self._credential=None;self._membership=None;self._mail=None;self._life=None;self._last=-1;self._login_ref=None;self._delivery_attempted=False

    def __repr__(self):return 'ProtectedInitialSession [redacted]'

    def __enter__(self):return self
    def __exit__(self,*args):self.close()

    def _time(self):
        now=self.clock()
        if type(now) is not int or not max(0,self._last)<=now<2**63:raise ValueError()
        self._last=now
        return now

    def _roots(self):
        self._time()
        for authority,operation,result_digest in self._proofs:
            authority.revalidate_completed(operation,result_digest=result_digest)
        self._time()

    def _check_current(self):
        if self._phase not in {'checking','admitted','writing','persisted'}:raise ValueError()
        self._roots()
        if self.password._committed_event(self.subject['account_ref'])!=self._credential:raise ValueError()
        if self.password.policy_authority is None or self.password.policy_authority.is_current(
                subject=snapshot_public_json(self.subject),policy_digest=self.password.current_policy,now=self._time()) is not True:
            raise ValueError()
        self._roots()
        current=self.members.verified_for_login(subject=self.subject,registration_ref=self.registration,authorize=self._roots)
        if current!=self._membership:raise ValueError()
        mail,profile=self.email._load(self.subject['account_ref']);self._roots()
        life=self.lifecycle._load(self.subject['account_ref']);self._roots()
        if (mail is None or profile is None or profile['email_verified'] is not True
                or mail['registration_ref']!=self.registration or life is None
                or life['registration_ref']!=self.registration
                or life['status'] not in {'device-verified','wallet-confirmed'}):raise ValueError()
        if self._mail is not None and (mail!=self._mail or life!=self._life):raise ValueError()
        self._mail,self._life=mail,life
        if self._login_ref is not None:
            if self.mfa.is_current_login(subject=snapshot_public_json(self.subject),login_ref=self._login_ref,
                    authorize=self._roots) is not True:raise ValueError()
            self._roots()
        if self._state is not None:
            transition(state=self._state,binding=self._state.binding,policy=self.policy,
                       token=self._token,now=self._time(),action='validate')
        self._roots()
        if self.password._committed_event(self.subject['account_ref'])!=self._credential:raise ValueError()

    def admit(self, *, password_request, device_request):
        """Deny the retired login route before reading factors or using authority."""
        if self._phase != 'new':
            raise CustodyDenied('INITIAL_SESSION_ATTEMPT_ALREADY_USED')
        self.close()
        raise CustodyDenied('INITIAL_SESSION_ADMISSION_DENIED')

    def describe_write(self, *, intent_ref):
        try:
            if self._phase!='admitted':raise ValueError()
            self._check_current()
            return self.sessions.write_plan(state=self._state,previous=None,intent_ref=intent_ref)
        except Exception:
            self.close()
            raise CustodyDenied('INITIAL_SESSION_PREPARATION_DENIED') from None

    def persist(self, *, intent_ref, challenge, root_receipt, login_write_guard=None):
        try:
            if type(login_write_guard) is not InitialLoginWriteGuard:raise ValueError()
            intent_ref,challenge,root_receipt=snapshot_public_json([intent_ref,challenge,root_receipt])
            if self._phase!='admitted':raise ValueError()
            plan=self.describe_write(intent_ref=intent_ref)
            if (challenge['scope']['subject']!=self.subject
                    or challenge['scope']['resource_digest']!=digest(plan)):raise ValueError()
            self._phase='writing';self._check_current()
            self.sessions.save_initial_login(state=self._state,intent_ref=intent_ref,
                challenge=challenge,root_receipt=root_receipt,guard=login_write_guard)
            self._phase='persisted';self._check_current()
            event,stored=self.sessions._load(self.subject['session_ref'])
            if stored!=self._state:raise ValueError()
            self.sessions.authority.revalidate_completed(self.sessions.authority._operation,result_digest=digest(event))
            self._check_current()
            return {'session_ref':self.subject['session_ref'],'revision':stored.revision,
                    'persisted':True,'native_delivery_available':False,'session_issued':False,'can_transact':False}
        except Exception:
            self.close()
            raise CustodyDenied('INITIAL_SESSION_PERSISTENCE_DENIED_OR_UNCERTAIN') from None

    def seal_native_delivery(self, *, request, device_signature):
        """Ciphertext preparation only; durable delivery uses ProtectedSessionDelivery."""
        return self._seal_native_delivery(request=request,device_signature=device_signature)

    def _seal_native_delivery(self, *, request, device_signature, before_release=None):
        """Internal hook persists an acknowledgement verifier before token wiping."""
        from .native_session_envelope import seal_session_token
        import base64
        if self._delivery_attempted:raise CustodyDenied('NATIVE_SESSION_DELIVERY_ALREADY_ATTEMPTED')
        self._delivery_attempted=True
        try:
            if type(device_signature) is not bytes:raise ValueError()
            request=snapshot_public_json(request)
            if self._phase!='persisted':raise ValueError()
            self._check_current()
            event,stored=self.sessions._load(self.subject['session_ref'])
            if stored!=self._state:raise ValueError()
            row=self.members._device(self.subject,self.registration,self.subject['device_ref'],self._roots)
            if (request['subject']!=self.subject or request['session_commit_digest']!=digest(event)
                    or request['device_fingerprint']!=row['public_key_fingerprint']
                    or request['expires_at']>min(stored.idle_expiry,stored.absolute_expiry)):raise ValueError()
            def authorize():
                self._check_current()
                self.sessions.authority.revalidate_completed(self.sessions.authority._operation,result_digest=digest(event))
                if not self.sessions.is_current(event):raise ValueError()
                return True
            envelope=seal_session_token(token=self._token,request=request,
                device_spki=base64.b64decode(row['public_key_spki'],validate=True),device_signature=device_signature,
                authorize=authorize,clock=self._time)
            if before_release is not None:before_release(envelope)
            authorize()
            return envelope
        except Exception:raise CustodyDenied('INITIAL_SESSION_NATIVE_DELIVERY_DENIED') from None
        finally:self.close()

    def close(self):
        if self._token is not None:self._token[:]=b'\0'*len(self._token)
        self._phase='closed'
