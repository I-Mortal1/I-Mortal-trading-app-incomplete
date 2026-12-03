"""Request-owned prospective renewal, protected native ACK, independent session CAS.

No public route, token getter, owner key, accepting attestation provider or automatic
retry. Requires an approved measured host and current independent root approvals.
Interrupted requests require explicit reconciliation/fresh admission, not replay.
"""
import base64
import hashlib
import hmac
import secrets
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
from .common import CustodyDenied, digest, hex_digest
from .registration_tee import RegistrationTeeAuthority
from .session_change import _ProtectedSessionChange
from .session_delivery import ProtectedSessionDelivery
from .session_policy import token_digest
from .native_session_envelope import recipient_key, seal_session_token
from .journal import AuthorizationJournal


class ProtectedSessionRenewal(_ProtectedSessionChange):
    def __init__(self, *, validation, authority, acknowledgement_authority, journal):
        super().__init__(validation=validation)
        delivery=validation.delivery
        services=(validation,validation.sessions,validation.members,validation.password)
        if (type(journal) is not AuthorizationJournal
                or type(authority) is not RegistrationTeeAuthority or type(acknowledgement_authority) is not RegistrationTeeAuthority
                or type(delivery) is not ProtectedSessionDelivery
                or delivery.sessions is not validation.sessions
                or authority in tuple(s.authority for s in services)+(delivery.authority,)
                or authority.journal is not validation.authority.journal
                or (authority.policy,authority._verifier.image,authority._verifier.channel)!=
                   (validation.authority.policy,validation.authority._verifier.image,validation.authority._verifier.channel)
                or journal.stream in {authority.journal.stream,delivery.journal.stream,*(s.journal.stream for s in
                    (validation.sessions,validation.members,validation.password))}
                or (hasattr(validation.sessions,'accounts') and journal.stream==validation.sessions.accounts.journal.stream)):
            raise CustodyDenied('PROTECTED_RENEWAL_COMPOSITION_REQUIRED')
        self.authority,self.journal,self.delivery=authority,journal,delivery
        self.acknowledgement_authority=acknowledgement_authority
        consuming=(validation.authority,validation.sessions.authority,delivery.authority,authority,acknowledgement_authority)
        if (len({id(a) for a in consuming})!=len(consuming)
                or any(a._operation is not None for a in consuming)
                or acknowledgement_authority.journal is not authority.journal
                or acknowledgement_authority in tuple(s.authority for s in services)
                or (acknowledgement_authority.policy,acknowledgement_authority._verifier.image,acknowledgement_authority._verifier.channel)!=
                   (authority.policy,authority._verifier.image,authority._verifier.channel)):
            raise CustodyDenied('FRESH_INDEPENDENT_RENEWAL_AUTHORITIES_REQUIRED')
        self._token=self._next=self._pending=self._acknowledged=self._successor=None
        self._deadline=None
        self._approvals=[]

    def __repr__(self):return 'ProtectedSessionRenewal [redacted]'

    @contextmanager
    def _exclusive(self):
        if not self._lock.acquire(blocking=False):raise CustodyDenied('PROTECTED_RENEWAL_BUSY')
        try:yield
        except Exception:
            self._phase='failed';self.close()
            raise CustodyDenied('PROTECTED_RENEWAL_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:self._lock.release()

    def _roots(self):
        now=super()._roots()
        if self._deadline is not None and now>=self._deadline:raise ValueError()
        for authority,operation,result in self._approvals:
            authority.revalidate_completed(operation,result_digest=result)
        # Root/provider I/O can consume the remaining lifetime or move the clock
        # backward. Never return the timestamp sampled before those calls.
        now=self.validation.clock()
        if type(now) is not int or not self._last<=now<2**63:raise ValueError()
        self._last=now
        if self._deadline is not None and now>=self._deadline:raise ValueError()
        if self._closed.is_set():raise ValueError()
        return now

    def _check(self, phase):
        if self._phase!=phase:raise ValueError()
        if phase=='prepared' and not hmac.compare_digest(token_digest(self._token),self._next.token_digest):raise ValueError()
        if self._successor is None:return self._current()
        return self._current(expected_event=self._successor,expected_state=self._next,require_delivery=False)

    @staticmethod
    def slot(subject, predecessor):
        return digest(dict(protocol='imortal-renewal-slot-v1',subject_digest=digest(subject),predecessor=digest(predecessor)))

    def prepare(self, *, plan, challenge, root_receipt, write_intent_ref):
        with self._exclusive():
            if self._phase!='new' or self._closed.is_set():raise ValueError()
            self._phase='preparing';hex_digest(write_intent_ref)
            now=self._capture(plan=plan,challenge=challenge,root_receipt=root_receipt,write_intent_ref=write_intent_ref)
            self._deadline=min(now+60,self._state.idle_expiry,self._state.absolute_expiry)
            self._token=bytearray(secrets.token_bytes(32))
            next_digest=token_digest(self._token)
            if hmac.compare_digest(next_digest,self._state.token_digest):raise ValueError()
            self._next=replace(self._state,token_digest=next_digest,revision=self._state.revision+1,touched_at=now,
                idle_expiry=min(now+self.validation.policy.idle_seconds,self._state.absolute_expiry))
            # Bounds and immutable predecessor rules are enforced by the real store.
            self.validation.sessions.write_plan(state=self._next,previous=self._state,intent_ref=self._intent)
            self._current();self._phase='prepared'
            return dict(prepared=True,session_ref=self._subject['session_ref'],revision=self._next.revision,
                session_issued=False,can_transact=False)

    def _seal_plan(self, request, intent_ref):
        self._check('prepared');hex_digest(intent_ref);recipient_key(request,now=self._roots())
        if (request['subject']!=self._subject or request['session_commit_digest']!=digest(self._event)
                or request['expires_at']>self._deadline):raise ValueError()
        return dict(protocol='imortal-prospective-renewal-seal-v1',subject_digest=digest(self._subject),
            predecessor_digest=digest(self._event),successor_state_digest=digest(asdict(self._next)),
            request_digest=digest(request),expires_at=request['expires_at'],intent_ref=intent_ref)

    def seal_plan(self, *, request, intent_ref):
        with self._exclusive():return self._seal_plan(deepcopy(request),intent_ref)

    def _approve(self, authority, challenge, receipt, plan):
        if challenge['scope']['subject']!=self._subject or challenge['scope']['operation']!='record.write':raise ValueError()
        return authority.consume(challenge,receipt,resource_digest=digest(plan))

    def _finish(self, authority, operation, event):
        authority.finish(operation,result_digest=digest(event))
        self._approvals.append((authority,deepcopy(operation),digest(event)))
        self._roots()

    def _append(self, previous, event, check):
        def write(rows):
            if rows.get(event['request_id'])!=previous:raise ValueError()
            check();return event
        self.journal._append(write);check()

    def seal(self, *, request, device_signature, intent_ref, challenge, root_receipt):
        with self._exclusive():
            request,challenge,root_receipt=deepcopy((request,challenge,root_receipt))
            plan=self._seal_plan(request,intent_ref)
            self._deadline=min(self._deadline,plan['expires_at'])
            operation=self._approve(self.authority,challenge,root_receipt,plan)
            completed=False
            try:
                def current():
                    self._check('prepared')
                    if not completed:self.authority.revalidate(operation)
                    if digest(asdict(self._next))!=plan['successor_state_digest']:raise ValueError()
                    if self._roots()>=plan['expires_at']:raise ValueError()
                    return True
                current();slot=self.slot(self._subject,self._event)
                preparing=dict(request_id=slot,state='renewal-sealing',operation_id=operation['request_id'],
                    subject_digest=plan['subject_digest'],predecessor_digest=plan['predecessor_digest'],
                    successor_state_digest=plan['successor_state_digest'],request_digest=plan['request_digest'],
                    expires_at=plan['expires_at'])
                self._append(None,preparing,current)
                row=self.validation.members._device(self._subject,self._registration,self._subject['device_ref'],self._roots)
                if request['device_fingerprint']!=row['public_key_fingerprint']:raise ValueError()
                envelope=seal_session_token(token=self._token,request=request,
                    device_spki=base64.b64decode(row['public_key_spki'],validate=True),device_signature=device_signature,
                    authorize=current,clock=self._roots)
                current();envelope_digest=digest(envelope)
                mac=hmac.digest(self._token,b'I-MORTAL:NATIVE-SESSION-STORED:V1\n'+envelope_digest.encode('ascii'),'sha256')
                pending={**preparing,'state':'renewal-pending','envelope_digest':envelope_digest,
                    'ack_verifier':hashlib.sha256(mac).hexdigest()}
                self._finish(self.authority,operation,pending);completed=True
                self._append(preparing,pending,current);self._pending=pending
                self._phase='delivered'
                return envelope
            finally:
                if self._token is not None:self._token[:]=b'\0'*len(self._token)
                if not completed:
                    try:self.authority.finish(operation)
                    except Exception:pass

    def _ack_plan(self, acknowledgement, intent_ref):
        self._check('delivered');hex_digest(intent_ref)
        if self.journal.current(self._pending['request_id'])!=self._pending or self._roots()>=self._pending['expires_at']:raise ValueError()
        return dict(protocol='imortal-prospective-renewal-ack-v1',pending_digest=digest(self._pending),
            ack_fingerprint=ProtectedSessionDelivery._ack(acknowledgement),intent_ref=intent_ref)

    def ack_plan(self, *, acknowledgement, intent_ref):
        with self._exclusive():return self._ack_plan(acknowledgement,intent_ref)

    def acknowledge(self, *, acknowledgement, intent_ref, challenge, root_receipt):
        with self._exclusive():
            plan=self._ack_plan(acknowledgement,intent_ref)
            authority=self.acknowledgement_authority
            operation=self._approve(authority,deepcopy(challenge),deepcopy(root_receipt),plan);completed=False
            try:
                def current():
                    self._check('delivered')
                    if not completed:authority.revalidate(operation)
                    if self._roots()>=self._pending['expires_at']:raise ValueError()
                taking={k:v for k,v in self._pending.items() if k!='ack_verifier'}
                taking.update(state='renewal-acknowledging',operation_id=operation['request_id'])
                self._append(self._pending,taking,current)
                if not hmac.compare_digest(plan['ack_fingerprint'],self._pending['ack_verifier']):raise ValueError()
                active={**taking,'state':'renewal-acknowledged','ack_plan_digest':digest(plan)}
                self._finish(authority,operation,active);completed=True
                self._append(taking,active,current);self._acknowledged=active;self._phase='acknowledged'
                return dict(acknowledged=True,session_issued=False,can_transact=False)
            finally:
                if not completed:
                    try:authority.finish(operation)
                    except Exception:pass

    def _write_plan(self):
        self._check('acknowledged')
        if (self.journal.current(self._acknowledged['request_id'])!=self._acknowledged
                or self._acknowledged['successor_state_digest']!=digest(asdict(self._next))):raise ValueError()
        return self.validation.sessions.write_plan(state=self._next,previous=self._state,intent_ref=self._intent)

    def describe_write(self):
        with self._exclusive():return deepcopy(self._write_plan())

    def commit(self, *, challenge, root_receipt):
        with self._exclusive():
            self._write_plan();self._phase='committing'
            result=self.validation.sessions.save(state=self._next,previous=self._state,intent_ref=self._intent,
                challenge=deepcopy(challenge),root_receipt=deepcopy(root_receipt))
            event,state=self.validation.sessions._load(self._subject['session_ref'])
            expected=dict(session_ref=self._subject['session_ref'],revision=self._next.revision,revoked=False,session_issued=False,can_transact=False)
            if result!=expected or state!=self._next:raise ValueError()
            self._successor=event
            self._approvals.append((self.validation.sessions.authority,deepcopy(self.validation.sessions.authority._operation),digest(event)))
            self._phase='committed';self._check('committed')
            return expected

    def _publish_plan(self, intent_ref):
        self._check('committed');hex_digest(intent_ref)
        if (self.journal.current(self._acknowledged['request_id'])!=self._acknowledged
                or self._acknowledged['successor_state_digest']!=digest(asdict(self._next))):raise ValueError()
        return dict(protocol='imortal-renewal-delivery-publication-v1',subject_digest=digest(self._subject),
            predecessor_digest=digest(self._event),acknowledgement_digest=digest(self._acknowledged),
            session_commit_digest=digest(self._successor),session_revision=self._next.revision,intent_ref=intent_ref)

    def publish_plan(self, *, intent_ref):
        with self._exclusive():return self._publish_plan(intent_ref)

    def publish(self, *, intent_ref, challenge, root_receipt):
        with self._exclusive():
            plan=self._publish_plan(intent_ref)
            operation=self._approve(self.delivery.authority,deepcopy(challenge),deepcopy(root_receipt),plan);completed=False
            try:
                def current():
                    self._check('committed')
                    if not completed:self.delivery.authority.revalidate(operation)
                slot=self.delivery.current_slot(subject=self._subject,session_event=self._successor)
                event=dict(request_id=slot,state='native-delivery-acknowledged',operation_id=operation['request_id'],
                    subject_digest=digest(self._subject),session_commit_digest=digest(self._successor),
                    request_digest=self._pending['request_digest'],envelope_digest=self._pending['envelope_digest'],
                    acknowledged_at=self._roots(),renewal_ack_digest=digest(self._acknowledged))
                self._finish(self.delivery.authority,operation,event);completed=True
                def append(rows):
                    if slot in rows:raise ValueError()
                    current();return event
                self.delivery.journal._append(append);current()
                reference=self.delivery.require_acknowledged(subject=self._subject,session_event=self._successor)
                current()
                self._phase='published'
                return dict(native_activation_available=True,activation_ref=reference,session_commit_digest=digest(self._successor),
                    revision=self._next.revision,session_issued=False,can_transact=False)
            finally:
                if not completed:
                    try:self.delivery.authority.finish(operation)
                    except Exception:pass

    def close(self):
        super().close()
        if self._token is not None:self._token[:]=b'\0'*len(self._token)
