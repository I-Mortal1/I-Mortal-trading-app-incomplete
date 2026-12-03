"""Explicit authenticated recovery of an ACKed, committed renewal publication.

Internal protected-host component only. No old-token grace, slot reset, session
write, key export, email bypass or native burned-reservation recovery. A fresh
root-approved proof of the committed NEW token is mandatory on each request.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
from .common import CustodyDenied, digest, hex_digest
from .journal import AuthorizationJournal
from .session_change import _ProtectedSessionChange
from .session_delivery import ProtectedSessionDelivery


class ProtectedRenewalReconciliation(_ProtectedSessionChange):
    def __init__(self, *, validation, delivery, journal):
        super().__init__(validation=validation)
        # Only this narrow recovery path validates without the publication that
        # it is recovering. It never returns general session authorization.
        if (validation.delivery is not None or type(delivery) is not ProtectedSessionDelivery
                or type(journal) is not AuthorizationJournal
                or delivery.sessions is not validation.sessions
                or delivery.authority.journal is not validation.authority.journal
                or (delivery.authority.policy,delivery.authority._verifier.image,delivery.authority._verifier.channel)!=
                   (validation.authority.policy,validation.authority._verifier.image,validation.authority._verifier.channel)
                or delivery.authority in (validation.authority,validation.sessions.authority,
                    validation.members.authority,validation.password.authority)
                or any(a._operation is not None for a in (validation.authority,delivery.authority))
                or len({journal.stream,delivery.journal.stream,validation.authority.journal.stream,
                    validation.sessions.journal.stream,validation.members.journal.stream,validation.password.journal.stream})!=6
                or (hasattr(validation.sessions,'accounts') and journal.stream==validation.sessions.accounts.journal.stream)):
            raise CustodyDenied('PROTECTED_RENEWAL_RECONCILIATION_COMPOSITION_REQUIRED')
        self.delivery,self.journal=delivery,journal
        self._ack=self._deadline=None

    def __repr__(self):return 'ProtectedRenewalReconciliation [redacted]'

    @contextmanager
    def _exclusive(self):
        if not self._lock.acquire(blocking=False):raise CustodyDenied('RECONCILIATION_BUSY')
        try:yield
        except Exception:
            self._phase='failed';self.close()
            raise CustodyDenied('RECONCILIATION_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:self._lock.release()

    def _roots(self):
        now=super()._roots()
        if self._deadline is not None and now>=self._deadline:raise ValueError()
        return now

    def _read_ack(self, ref):
        hex_digest(ref)
        event=self.journal.current(ref)
        fields={'request_id','state','operation_id','subject_digest','predecessor_digest',
            'successor_state_digest','request_digest','expires_at','envelope_digest','ack_plan_digest'}
        if type(event) is not dict or set(event)!=fields or event['state']!='renewal-acknowledged':raise ValueError()
        for key in fields-{'state','expires_at'}:hex_digest(event[key])
        if (type(event['expires_at']) is not int or self._roots()>=event['expires_at']
                or self._state.revision<2 or event['subject_digest']!=digest(self._subject)
                or event['successor_state_digest']!=digest(asdict(self._state))
                or event['predecessor_digest']==digest(self._event)
                or event['request_id']!=digest(dict(protocol='imortal-renewal-slot-v1',
                    subject_digest=digest(self._subject),predecessor=event['predecessor_digest']))):raise ValueError()
        root=self.validation.authority.journal.current(event['operation_id'])
        if not root or root.get('state')!='signed' or root.get('signature_digest')!=digest(event):raise ValueError()
        self._roots()
        return event

    def prepare(self, *, plan, challenge, root_receipt, renewal_ref):
        with self._exclusive():
            if self._phase!='new':raise ValueError()
            self._phase='preparing';hex_digest(renewal_ref)
            now=self._capture(plan=plan,challenge=challenge,root_receipt=root_receipt,write_intent_ref=renewal_ref)
            self._ack=self._read_ack(renewal_ref)
            # Neither a fresh root nor a restart extends native candidate life.
            self._deadline=min(now+30,self._ack['expires_at'],self._state.idle_expiry,self._state.absolute_expiry)
            self._phase='prepared';self._check()
            return dict(prepared=True,revision=self._state.revision,session_issued=False,can_transact=False)

    def _check(self):
        if self._phase!='prepared':raise ValueError()
        self._current()
        if self._read_ack(self._ack['request_id'])!=self._ack:raise ValueError()
        # Anchor/network I/O must not hide a session or factor change.
        self._current()

    def _publication(self):
        slot=self.delivery.current_slot(subject=self._subject,session_event=self._event)
        event=self.delivery.journal.current(slot)
        if event is not None:
            self.delivery.require_acknowledged(subject=self._subject,session_event=self._event)
            if (event.get('request_digest')!=self._ack['request_digest']
                    or event.get('envelope_digest')!=self._ack['envelope_digest']
                    or event.get('renewal_ack_digest')!=digest(self._ack)):raise ValueError()
        self._check()
        return slot,event

    def _plan(self, intent_ref):
        hex_digest(intent_ref);self._check()
        slot,event=self._publication()
        return dict(protocol='imortal-renewal-reconciliation-v1',subject_digest=digest(self._subject),
            renewal_ack_digest=digest(self._ack),session_commit_digest=digest(self._event),
            session_revision=self._state.revision,delivery_slot=slot,
            action='read-existing' if event is not None else 'publish-missing',
            existing_digest=digest(event) if event is not None else None,
            expires_at=self._deadline,intent_ref=intent_ref)

    def describe(self, *, intent_ref):
        with self._exclusive():return self._plan(intent_ref)

    def reconcile(self, *, plan, challenge, root_receipt):
        with self._exclusive():
            plan,challenge,root_receipt=deepcopy((plan,challenge,root_receipt))
            if plan!=self._plan(plan['intent_ref']):raise ValueError()
            expected_operation='record.read' if plan['action']=='read-existing' else 'record.write'
            if challenge['scope']['subject']!=self._subject or challenge['scope']['operation']!=expected_operation:raise ValueError()
            authority=self.delivery.authority
            operation=authority.consume(challenge,root_receipt,resource_digest=digest(plan));completed=False
            try:
                def current():
                    if completed:authority.revalidate_completed(operation,result_digest=digest(event))
                    else:authority.revalidate(operation)
                    self._check()
                current()
                slot,existing=self._publication()
                if slot!=plan['delivery_slot'] or (digest(existing) if existing is not None else None)!=plan['existing_digest']:raise ValueError()
                event=existing if existing is not None else dict(request_id=slot,state='native-delivery-acknowledged',
                    operation_id=operation['request_id'],subject_digest=digest(self._subject),
                    session_commit_digest=digest(self._event),request_digest=self._ack['request_digest'],
                    envelope_digest=self._ack['envelope_digest'],acknowledged_at=self._roots(),renewal_ack_digest=digest(self._ack))
                current();authority.finish(operation,result_digest=digest(event));completed=True;current()
                if existing is None:
                    def append(rows):
                        if slot in rows:raise ValueError()
                        current();return event
                    self.delivery.journal._append(append)
                current()
                if self.delivery.journal.current(slot)!=event:raise ValueError()
                reference=self.delivery.require_acknowledged(subject=self._subject,session_event=self._event)
                current();self._phase='reconciled'
                return dict(native_activation_available=True,activation_ref=reference,
                    session_commit_digest=digest(self._event),revision=self._state.revision,
                    session_issued=False,can_transact=False)
            finally:
                if not completed:
                    try:authority.finish(operation)
                    except Exception:pass
