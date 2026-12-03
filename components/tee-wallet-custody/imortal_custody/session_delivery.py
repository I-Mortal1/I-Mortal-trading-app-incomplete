"""Independently anchored native storage acknowledgement; not a login route.

No token/MAC is journalled. Only a one-use acknowledgement fingerprint is kept.
An interrupted commit remains unavailable. No automatic delivery or ACK retry.
"""
import base64,hashlib,hmac
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from .registration_tee import RegistrationTeeAuthority
from .session_store import ProtectedSessionStore
from .session_sql_store import ProtectedSqlSessionStore
from .native_session_envelope import recipient_key


class ProtectedSessionDelivery:
    def __init__(self, *, authority, sessions, journal, clock):
        if (type(authority) is not RegistrationTeeAuthority or type(sessions) not in (ProtectedSessionStore,ProtectedSqlSessionStore)
                or not callable(clock) or authority.journal is not sessions.authority.journal
                or authority is sessions.authority or
                (authority.policy,authority._verifier.image,authority._verifier.channel)!=
                (sessions.authority.policy,sessions.authority._verifier.image,sessions.authority._verifier.channel)
                or len({journal.stream,sessions.journal.stream,authority.journal.stream})!=3
                or (type(sessions) is ProtectedSqlSessionStore and journal.stream==sessions.accounts.journal.stream)):
            raise CustodyDenied('PROTECTED_SESSION_DELIVERY_REQUIRED')
        self.authority,self.sessions,self.journal,self.clock=authority,sessions,journal,clock
        self._last=-1
    def __repr__(self):return 'ProtectedSessionDelivery [redacted]'
    def _now(self):
        now=self.clock()
        if type(now) is not int or not max(0,self._last)<=now<2**63:raise CustodyDenied('DELIVERY_CLOCK_DENIED')
        self._last=now;return now
    @staticmethod
    def slot(session_ref):
        # Legacy initial-login slot only. Never reuse/reset it for rotation.
        return digest({'protocol':'imortal-native-delivery-slot-v1','session_ref':hex_digest(session_ref)})
    def current_slot(self, *, subject, session_event):
        """Resolve from exact committed state, never caller-supplied revision claims.

        This is a storage/replay boundary, not renewal authorization or issuance.
        The v2 writer/issuer and candidate ACK protocol are not deployed here.
        """
        subject,session_event=snapshot_public_json([subject,session_event])
        current,state=self._session(subject)
        if current!=session_event:
            raise CustodyDenied('DELIVERY_NOT_CURRENT')
        if state.revision==1:return self.slot(subject['session_ref'])
        return digest(dict(protocol='imortal-native-delivery-slot-v2',subject_digest=digest(subject),
            session_commit_digest=digest(current),session_revision=state.revision))
    @staticmethod
    def _subject(subject):
        if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('INVALID_DELIVERY_SUBJECT')
        for value in subject.values():hex_digest(value)
    def _session(self,subject):
        self._subject(subject)
        event,state=self.sessions._load(subject['session_ref'])
        if (state is None or state.revoked or any(getattr(state.binding,k)!=v for k,v in subject.items())
                or not state.touched_at<=self._now()<min(state.idle_expiry,state.absolute_expiry)):
            raise CustodyDenied('DELIVERY_SESSION_NOT_CURRENT')
        return event,state
    def _committed(self,event,state):
        if event is None or event.get('state')!=state:raise CustodyDenied('DELIVERY_NOT_CURRENT')
        root=self.authority.journal.current(event['operation_id'])
        if not root or root.get('state')!='signed' or root.get('signature_digest')!=digest(event):
            raise CustodyDenied('DELIVERY_ROOT_NOT_CURRENT')
        return event
    def seal_plan(self, *, request, intent_ref):
        request,intent_ref=snapshot_public_json([request,intent_ref])
        recipient_key(request,now=self._now());hex_digest(intent_ref)
        event,state=self._session(request['subject'])
        if state.revision!=1:raise CustodyDenied('INITIAL_DELIVERY_REQUIRES_INITIAL_SESSION')
        if request['session_commit_digest']!=digest(event) or request['expires_at']>min(state.idle_expiry,state.absolute_expiry):
            raise CustodyDenied('DELIVERY_BINDING_DENIED')
        return dict(protocol='imortal-native-delivery-prepare-v1',request_digest=digest(request),
                    subject_digest=digest(request['subject']),session_commit_digest=digest(event),
                    expires_at=request['expires_at'],intent_ref=intent_ref)
    def seal(self, *, issuer, request, device_signature, intent_ref, challenge, root_receipt):
        from .initial_session import ProtectedInitialSession
        request,intent_ref,challenge,root_receipt=snapshot_public_json([request,intent_ref,challenge,root_receipt])
        if type(device_signature) is not bytes or len(device_signature)!=64:
            raise CustodyDenied('EXACT_DELIVERY_SIGNATURE_REQUIRED')
        if (type(issuer) is not ProtectedInitialSession or issuer.sessions is not self.sessions
                or self.journal.stream in {issuer.password.journal.stream,issuer.members.journal.stream,
                                          issuer.email.journal.stream,issuer.lifecycle.journal.stream}
                or self.authority in (issuer.password.authority,issuer.members.authority)) :
            raise CustodyDenied('EXACT_DELIVERY_ISSUER_REQUIRED')
        plan=self.seal_plan(request=request,intent_ref=intent_ref)
        if challenge['scope']['subject']!=request['subject'] or challenge['scope']['operation']!='record.write':
            raise CustodyDenied('DELIVERY_ROOT_SCOPE_REQUIRED')
        slot=self.current_slot(subject=request['subject'],session_event=self._session(request['subject'])[0])
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan));completed=None
        try:
            def current():
                if completed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=completed)
                if digest(self._session(request['subject'])[0])!=plan['session_commit_digest'] or self._now()>=plan['expires_at']:
                    raise CustodyDenied('DELIVERY_NOT_CURRENT')
            current()
            preparing=dict(request_id=slot,state='native-delivery-preparing',operation_id=operation['request_id'],
                subject_digest=plan['subject_digest'],session_commit_digest=plan['session_commit_digest'],
                request_digest=plan['request_digest'],expires_at=plan['expires_at'],plan_digest=digest(plan))
            def reserve(rows):
                if slot in rows:raise CustodyDenied('DELIVERY_ALREADY_RESERVED')
                current();return preparing
            self.journal._append(reserve);current()
            def before_release(envelope):
                nonlocal completed
                current()
                package_digest=digest(envelope)
                mac=hmac.digest(issuer._token,b'I-MORTAL:NATIVE-SESSION-STORED:V1\n'+package_digest.encode('ascii'),'sha256')
                pending={**preparing,'state':'native-delivery-pending','envelope_digest':package_digest,
                         'ack_verifier':hashlib.sha256(mac).hexdigest()}
                self.authority.finish(operation,result_digest=digest(pending));completed=digest(pending);current()
                def publish(rows):
                    if rows.get(slot)!=preparing:raise CustodyDenied('DELIVERY_NOT_CURRENT')
                    current();return pending
                self.journal._append(publish);current()
                if self._committed(self.journal.current(slot),'native-delivery-pending')!=pending:
                    raise CustodyDenied('DELIVERY_NOT_CURRENT')
            return issuer._seal_native_delivery(request=request,device_signature=device_signature,before_release=before_release)
        except Exception:
            issuer.close()
            if completed is None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('DELIVERY_PREPARATION_UNCERTAIN_DO_NOT_RETRY') from None
    @staticmethod
    def _ack(acknowledgement):
        try:
            if type(acknowledgement) is not str or len(acknowledgement)!=44:raise ValueError()
            raw=base64.b64decode(acknowledgement,validate=True)
            if len(raw)!=32 or base64.b64encode(raw).decode()!=acknowledgement:raise ValueError()
            return hashlib.sha256(raw).hexdigest()
        except Exception:raise CustodyDenied('INVALID_DELIVERY_ACKNOWLEDGEMENT') from None
    def ack_plan(self, *, subject, request_digest, envelope_digest, acknowledgement, intent_ref):
        subject,request_digest,envelope_digest,intent_ref=snapshot_public_json([subject,request_digest,envelope_digest,intent_ref])
        ack_fingerprint=ProtectedSessionDelivery._ack(acknowledgement)
        self._subject(subject)
        for ref in (request_digest,envelope_digest,intent_ref):hex_digest(ref)
        event,state=self._session(subject)
        slot=self.current_slot(subject=subject,session_event=event)
        pending=self._committed(self.journal.current(slot),'native-delivery-pending')
        if (pending['subject_digest']!=digest(subject) or pending['session_commit_digest']!=digest(event)
                or pending['request_digest']!=request_digest or pending['envelope_digest']!=envelope_digest
                or self._now()>=pending['expires_at']):raise CustodyDenied('DELIVERY_NOT_CURRENT')
        plan=dict(protocol='imortal-native-delivery-ack-v1',subject_digest=digest(subject),
            request_digest=request_digest,envelope_digest=envelope_digest,ack_fingerprint=ack_fingerprint,
            pending_digest=digest(pending),intent_ref=intent_ref)
        if state.revision>1:
            plan.update(protocol='imortal-native-delivery-ack-v2',session_commit_digest=digest(event),session_revision=state.revision)
        return plan
    def acknowledge(self, *, subject, request_digest, envelope_digest, acknowledgement, intent_ref, challenge, root_receipt):
        subject,request_digest,envelope_digest,intent_ref,challenge,root_receipt=snapshot_public_json([
            subject,request_digest,envelope_digest,intent_ref,challenge,root_receipt])
        plan=self.ack_plan(subject=subject,request_digest=request_digest,envelope_digest=envelope_digest,
                           acknowledgement=acknowledgement,intent_ref=intent_ref)
        if challenge['scope']['subject']!=subject or challenge['scope']['operation']!='record.write':
            raise CustodyDenied('DELIVERY_ROOT_SCOPE_REQUIRED')
        slot=self.current_slot(subject=subject,session_event=self._session(subject)[0])
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan));completed=None
        try:
            pending=self._committed(self.journal.current(slot),'native-delivery-pending')
            def current():
                if completed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=completed)
                if digest(self._session(subject)[0])!=pending['session_commit_digest'] or self._now()>=pending['expires_at']:
                    raise CustodyDenied('DELIVERY_NOT_CURRENT')
            current()
            taking={k:v for k,v in pending.items() if k!='ack_verifier'}
            taking.update(state='native-delivery-acknowledging',operation_id=operation['request_id'])
            def reserve(rows):
                if rows.get(slot)!=pending or digest(pending)!=plan['pending_digest']:raise CustodyDenied('DELIVERY_NOT_CURRENT')
                current();return taking
            self.journal._append(reserve)
            if not hmac.compare_digest(pending['ack_verifier'],plan['ack_fingerprint']):raise CustodyDenied('DELIVERY_PROOF_DENIED')
            current();active={**taking,'state':'native-delivery-acknowledged','acknowledged_at':self._now(),'ack_plan_digest':digest(plan)}
            self.authority.finish(operation,result_digest=digest(active));completed=digest(active);current()
            def publish(rows):
                if rows.get(slot)!=taking:raise CustodyDenied('DELIVERY_NOT_CURRENT')
                current();return active
            self.journal._append(publish);current()
            reference=self.require_acknowledged(subject=subject,session_event=self._session(subject)[0])
            return dict(acknowledged=True,activation_ref=reference,session_issued=False,can_transact=False)
        except Exception:
            if completed is None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('DELIVERY_ACK_UNCERTAIN_DO_NOT_RETRY') from None
    def require_acknowledged(self, *, subject, session_event):
        subject,session_event=snapshot_public_json([subject,session_event]);self._subject(subject)
        slot=self.current_slot(subject=subject,session_event=session_event)
        event=self._committed(self.journal.current(slot),'native-delivery-acknowledged')
        current,_=self._session(subject)
        if (event['subject_digest']!=digest(subject) or event['session_commit_digest']!=digest(session_event)
                or current!=session_event):raise CustodyDenied('DELIVERY_NOT_CURRENT')
        return digest(event)
