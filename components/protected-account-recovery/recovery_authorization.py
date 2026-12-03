"""One-use recovery authorization consumer for a protected account host.

No email OTP, signing key, session, wallet grant or network endpoint is created.
Issuer and provider trust must be independently accepted in the measured host.
"""
import hashlib
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from imortal_custody.common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from imortal_custody.journal import AuthorizationJournal

DOMAIN=b'I-MORTAL:RECOVERY-AUTHORIZATION:V1\n'
FIELDS={'protocol','issuer_fingerprint','grant_ref','subject_digest','registration_ref',
        'target_device_ref','target_fingerprint','target_revision','action','plan_digest',
        'recovery_ref','email_binding_digest','email_revision','issued_at','expires_at'}


class ProtectedRecoveryAuthorization:
    def __init__(self, *, journal, reserved_streams, issuer_spki, issuer_fingerprint,
                 read_grant, issuer_current, current_email_binding, queue_notification, clock,
                 maximum_lifetime_seconds):
        if (type(journal) is not AuthorizationJournal or type(reserved_streams) is not tuple
                or len(reserved_streams)<3):
            raise CustodyDenied('SEPARATE_RECOVERY_AUTHORIZATION_JOURNAL_REQUIRED')
        try:
            for stream in reserved_streams:
                if type(stream) is not str:raise ValueError()
                hex_digest(stream)
            if type(journal.stream) is not str:raise ValueError()
            hex_digest(journal.stream)
            if len(set(reserved_streams))!=len(reserved_streams) or journal.stream in reserved_streams:
                raise ValueError()
        except Exception:
            raise CustodyDenied('SEPARATE_RECOVERY_AUTHORIZATION_JOURNAL_REQUIRED') from None
        if '_append' in vars(journal) or 'current' in vars(journal):
            raise CustodyDenied('PINNED_RECOVERY_JOURNAL_METHODS_REQUIRED')
        if (type(issuer_spki) is not bytes or not 1<=len(issuer_spki)<=512
                or type(issuer_fingerprint) is not str
                or hashlib.sha256(issuer_spki).hexdigest()!=hex_digest(issuer_fingerprint)
                or type(maximum_lifetime_seconds) is not int or not 1<=maximum_lifetime_seconds<=600
                or not all(callable(x) for x in (read_grant,issuer_current,current_email_binding,queue_notification,clock))):
            raise CustodyDenied('EXPLICIT_RECOVERY_AUTHORIZATION_PROVIDERS_REQUIRED')
        try:
            key=serialization.load_der_public_key(issuer_spki)
            if (not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1)
                    or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=issuer_spki):
                raise ValueError()
        except Exception:raise CustodyDenied('PINNED_RECOVERY_ISSUER_REQUIRED') from None
        self.journal,self.key,self.fingerprint=journal,key,issuer_fingerprint
        self.read_grant,self.email,self.notify=read_grant,current_email_binding,queue_notification
        self.issuer_current=issuer_current
        self.clock,self.lifetime=clock,maximum_lifetime_seconds
        self._verify=key.verify
        self._journal_append=AuthorizationJournal._append
        self._journal_current=AuthorizationJournal.current
        self._pins=(journal,key,issuer_fingerprint,read_grant,current_email_binding,
                    queue_notification,issuer_current,clock,maximum_lifetime_seconds,self._verify,
                    self._journal_append,self._journal_current)

    @staticmethod
    def _ref(value):
        if type(value) is not str:raise ValueError()
        return hex_digest(value)

    @staticmethod
    def _revision(value):
        if type(value) is not int or not 1<=value<2**63:raise ValueError()
        return value

    @staticmethod
    def slot(grant_ref):
        return digest({'protocol':'imortal-recovery-authorization-slot-v1','grant_ref':hex_digest(grant_ref)})

    def consume_authorization(self, *, subject, registration_ref, action, target,
                              pending, plan_digest, evidence_ref, authorize):
        try:
            pins=self._pins
            def ports_current():
                if type(pins) is not tuple or len(pins)!=12 or self._pins is not pins:raise ValueError()
                values=(self.journal,self.key,self.fingerprint,self.read_grant,self.email,
                        self.notify,self.issuer_current,self.clock,self.lifetime,self._verify,
                        self._journal_append,self._journal_current)
                if any(a is not b for a,b in zip(pins,values)):raise ValueError()
                if type(self.journal) is not AuthorizationJournal:raise ValueError()
                if '_append' in vars(self.journal) or 'current' in vars(self.journal):raise ValueError()
                if (AuthorizationJournal._append is not self._journal_append or
                        AuthorizationJournal.current is not self._journal_current):raise ValueError()
            ports_current()
            subject, registration_ref, action, target, pending, plan_digest, evidence_ref = snapshot_public_json(
                [subject, registration_ref, action, target, pending, plan_digest, evidence_ref])
            if (type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}
                    or type(target) is not dict or type(pending) is not dict
                    or set(pending)!={'target_device_ref','fingerprint','request_ref','not_before','expires_at'}
                    or action not in {'request-recovery','complete-recovery'} or not callable(authorize)):
                raise ValueError()
            subject={k:self._ref(v) for k,v in subject.items()}
            registration_ref=self._ref(registration_ref);plan_digest=self._ref(plan_digest);evidence_ref=self._ref(evidence_ref)
            device=self._ref(target['device_ref']);fingerprint=self._ref(target['public_key_fingerprint'])
            revision=self._revision(target['revision'])
            pending=dict(pending)
            for name in ('target_device_ref','fingerprint','request_ref'):self._ref(pending[name])
            if (device!=subject['device_ref'] or pending['target_device_ref']!=device
                    or pending['fingerprint']!=fingerprint
                    or type(pending['not_before']) is not int or type(pending['expires_at']) is not int
                    or not 0<=pending['not_before']<pending['expires_at']<2**63):raise ValueError()
            observed=-1
            def current():
                nonlocal observed
                ports_current()
                if authorize() is not None:raise ValueError()
                ports_current()
                now=self.clock()
                ports_current()
                if type(now) is not int or not max(0,observed)<=now<2**63-600:raise ValueError()
                observed=now
                if action=='request-recovery':
                    if not now<pending['not_before']<pending['expires_at']:raise ValueError()
                elif not pending['not_before']<=now<pending['expires_at']:raise ValueError()
                return now
            current()
            if self.issuer_current(issuer_fingerprint=self.fingerprint,purpose='account-recovery-authorization',authorize=authorize) is not None:raise ValueError()
            current()
            proof=self.read_grant(evidence_ref=evidence_ref,authorize=authorize)
            current()
            if (type(proof) is not dict or any(type(key) is not str for key in proof)
                    or set(proof)!={'payload','signature'} or type(proof['payload']) is not dict):
                raise ValueError()
            payload=snapshot_public_json(proof['payload']);signature=proof['signature']
            if set(payload)!=FIELDS or payload['protocol']!='imortal-recovery-authorization-v1':raise ValueError()
            for name in FIELDS-{'protocol','target_revision','email_revision','action','issued_at','expires_at'}:
                self._ref(payload[name])
            self._revision(payload['target_revision']);self._revision(payload['email_revision'])
            if (type(signature) is not bytes or len(signature)!=64
                    or type(payload['issued_at']) is not int or type(payload['expires_at']) is not int
                    or not 0<=payload['issued_at']<payload['expires_at']<2**63
                    or payload['expires_at']-payload['issued_at']>self.lifetime):raise ValueError()
            expected=dict(issuer_fingerprint=self.fingerprint,grant_ref=evidence_ref,
                subject_digest=digest(subject),registration_ref=registration_ref,target_device_ref=device,
                target_fingerprint=fingerprint,target_revision=revision,action=action,plan_digest=plan_digest,
                recovery_ref=pending['request_ref'])
            if any(payload[k]!=v for k,v in expected.items()):raise ValueError()
            admitted_at=current()
            if not payload['issued_at']<=admitted_at<payload['expires_at']:raise ValueError()
            self._verify(encode_dss_signature(int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big')),
                            DOMAIN+canonical(payload),ec.ECDSA(hashes.SHA256()))
            def still_current():
                now=current()
                if not payload['issued_at']<=now<payload['expires_at']:raise ValueError()
                if self.issuer_current(issuer_fingerprint=self.fingerprint,purpose='account-recovery-authorization',authorize=authorize) is not None:raise ValueError()
                current()
                binding=self.email(account_ref=subject['account_ref'],registration_ref=registration_ref,authorize=authorize)
                binding=snapshot_public_json(binding)
                if (type(binding) is not dict or set(binding)!={'binding_digest','revision'}
                        or self._ref(binding['binding_digest'])!=payload['email_binding_digest']
                        or self._revision(binding['revision'])!=payload['email_revision']):raise ValueError()
                if not payload['issued_at']<=current()<payload['expires_at']:raise ValueError()
            still_current()
            slot=self.slot(evidence_ref)
            event={'request_id':slot,'state':'recovery-authorization-spent','binding_digest':digest(payload)}
            def burn(rows):
                still_current()
                if slot in rows:raise ValueError()
                return event
            # Burn first, durably and independently anchored. Any later uncertainty
            # remains spent, including notification failure or parent commit loss.
            self._journal_append(self.journal,burn)
            still_current()
            if self.notify(account_ref=subject['account_ref'],registration_ref=registration_ref,
                    action=action,target_fingerprint=fingerprint,binding_digest=event['binding_digest'],
                    authorize=authorize) is not None:raise ValueError()
            still_current()
            readback=snapshot_public_json(self._journal_current(self.journal,slot))
            still_current()
            if readback!=event:raise ValueError()
            still_current()
            return True
        except Exception:
            raise CustodyDenied('RECOVERY_AUTHORIZATION_DENIED_OR_UNCERTAIN') from None
