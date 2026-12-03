"""Fresh recovery OTP proof producer; protected providers required, no transport.

No device private key, email address or raw OTP is serialized into the journal.
This component grants no account/device membership, session or spending rights.
"""
from copy import deepcopy
import hashlib
import hmac
import secrets
from imortal_custody.common import CustodyDenied, canonical, digest, snapshot_public_json
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from imortal_custody.registration_tee import RegistrationTeeAuthority
from recovery_grant_issuer import ProtectedRecoveryGrantIssuer, EMAIL_DOMAIN, _public_key, _ref, _revision, _verify


class ProtectedRecoveryEmailProof:
    def __init__(self, *, journal, authority, reserved_streams, issuer_spki,
                 issuer_fingerprint, current_email_binding, key_current,
                 verifier_mac, verifier_key_ref, reserve_delivery, deliver, take_code, sign_digest,
                 clock, challenge_lifetime_seconds=900, proof_lifetime_seconds=60):
        try:
            if (type(journal) is not AuthorizationJournal or type(authority) is not RegistrationTeeAuthority
                    or type(reserved_streams) is not tuple or len(reserved_streams)<3):raise ValueError()
            for value in reserved_streams:_ref(value)
            _ref(journal.stream);_ref(authority.journal.stream)
            if (len(set(reserved_streams))!=len(reserved_streams)
                    or authority.journal.stream not in reserved_streams or journal.stream in reserved_streams):raise ValueError()
            _ref(issuer_fingerprint)
            for value,maximum in ((challenge_lifetime_seconds,900),(proof_lifetime_seconds,600)):
                if type(value) is not int or not 1<=value<=maximum:raise ValueError()
            if proof_lifetime_seconds>challenge_lifetime_seconds:raise ValueError()
            if not all(callable(x) for x in (current_email_binding,key_current,verifier_mac,reserve_delivery,deliver,take_code,sign_digest,clock)):raise ValueError()
            quota=getattr(reserve_delivery,'__self__',None)
            if (type(quota) is not ProtectedRecoveryEmailQuota or reserve_delivery!=quota.reserve
                    or quota.journal.stream in {journal.stream,*reserved_streams}
                    or not {journal.stream,*reserved_streams}<=set(quota._reserved)
                    or quota.journal.path.resolve()==journal.path.resolve()):raise ValueError()
            _ref(verifier_key_ref)
            if verifier_key_ref==issuer_fingerprint:raise ValueError()
            self.key=_public_key(issuer_spki,issuer_fingerprint)
        except Exception:raise CustodyDenied('PROTECTED_RECOVERY_EMAIL_PROVIDERS_REQUIRED') from None
        self.journal,self.authority=journal,authority
        self.pin=issuer_fingerprint;self.verifier_key=verifier_key_ref;self.quota=quota
        self.email,self.key_current=current_email_binding,key_current
        self.mac,self.reserve,self.deliver,self.take,self.sign=verifier_mac,reserve_delivery,deliver,take_code,sign_digest
        self.clock,self.ttl,self.proof_ttl=clock,challenge_lifetime_seconds,proof_lifetime_seconds

    def __repr__(self):return 'ProtectedRecoveryEmailProof [no stored OTP or private signing key]'

    @staticmethod
    def slot(account):return digest({'protocol':'imortal-recovery-email-account-v1','account_ref':_ref(account)})

    @staticmethod
    def describe(*, subject, action, context, challenge_ref, input_ref, intent_ref):
        try:
            subject,action,context,challenge_ref,input_ref,intent_ref=snapshot_public_json(
                [subject,action,context,challenge_ref,input_ref,intent_ref])
            if action not in {'issue','verify'}:raise ValueError()
            expected=ProtectedRecoveryGrantIssuer.describe(subject=subject,**{name:context[name] for name in (
                'registration_ref','action','target','pending','plan_digest','evidence_ref','email_proof_ref','intent_ref')})
            if context!=expected:raise ValueError()
            for value in (challenge_ref,input_ref,intent_ref):_ref(value)
            return deepcopy(dict(protocol='imortal-recovery-email-operation-v1',subject_digest=digest(subject),
                action=action,context=context,challenge_ref=challenge_ref,input_ref=input_ref,intent_ref=intent_ref))
        except Exception:raise CustodyDenied('EXACT_RECOVERY_EMAIL_PLAN_REQUIRED') from None

    def apply(self, *, plan, challenge, root_receipt):
        require_accepted_treasury_jit_signing()
        code=None;operation=None;completed=None;observed=-1;deadline=None
        try:
            plan,challenge,root_receipt=snapshot_public_json([plan,challenge,root_receipt]);subject=challenge['scope']['subject']
            if (plan!=self.describe(subject=subject,**{name:plan[name] for name in ('action','context','challenge_ref','input_ref','intent_ref')})
                    or challenge['scope']['operation']!='record.write'):raise ValueError()
            operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
            context=plan['context'];pending=context['pending'];slot=self.slot(subject['account_ref'])
            def authorize():
                nonlocal observed
                if completed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=completed)
                now=self.clock()
                if type(now) is not int or not max(0,observed)<=now<2**63-3600:raise ValueError()
                observed=now
                if deadline is not None and now>=deadline:raise ValueError()
                if context['action']=='request-recovery':
                    if not now<pending['not_before']<pending['expires_at']:raise ValueError()
                elif not pending['not_before']<=now<pending['expires_at']:raise ValueError()
                return now
            def binding():
                authorize()
                row=self.email(account_ref=subject['account_ref'],registration_ref=context['registration_ref'],authorize=authorize)
                row=snapshot_public_json(row)
                if type(row) is not dict or set(row)!={'binding_digest','revision'}:raise ValueError()
                _ref(row['binding_digest']);_revision(row['revision']);authorize();return deepcopy(row)
            def current(expected):
                if binding()!=expected:raise ValueError()
                if self.key_current(issuer_fingerprint=self.pin,purpose='recovery-email-proof',authorize=authorize) is not None:raise ValueError()
                return authorize()
            def load():
                event=self.journal.current(slot);authorize()
                if event is not None:
                    commit=self.authority.journal.current(event['operation_id'])
                    if not commit or commit['state']!='signed' or commit['signature_digest']!=digest(event):raise ValueError()
                return event
            now=authorize();email=binding();current(email);old=load()
            if plan['action']=='issue':
                if old is not None and (now<old['updated_at']+60 or old['challenge_ref']==plan['challenge_ref']):raise ValueError()
                # Independent durable per-account/global delivery quotas must reserve
                # before generating/sending. None is an acknowledgement, not True.
                if self.reserve!=self.quota.reserve:raise ValueError()
                if self.reserve(account_ref=subject['account_ref'],registration_ref=context['registration_ref'],
                    challenge_ref=plan['challenge_ref'],authorize=authorize) is not None:raise ValueError()
                now=current(email)
                code=bytearray(f'{secrets.randbelow(100000000):08d}','ascii')
                event=dict(request_id=slot,state='recovery-email-pending',operation_id=operation['request_id'],
                    challenge_ref=plan['challenge_ref'],context_digest=digest(context),binding=email,
                    issued_at=now,expires_at=min(now+self.ttl,pending['expires_at']),updated_at=now,attempts=0)
                deadline=event['expires_at']
                message=self._message(event,code)
                try:tag=self.mac(key_ref=self.verifier_key,purpose='recovery-email-otp',message=message,authorize=authorize)
                finally:message[:]=b'\0'*len(message)
                if type(tag) is not bytes or len(tag)!=32:raise ValueError()
                event['verifier_tag']=tag.hex();current(email)
                def insert(rows):
                    current(email)
                    if rows.get(slot)!=old:raise ValueError()
                    return event
                self.journal._append(insert)
                if self.deliver(account_ref=subject['account_ref'],registration_ref=context['registration_ref'],
                    email_binding=deepcopy(email),challenge_ref=plan['challenge_ref'],code=code,
                    expires_at=event['expires_at'],authorize=authorize) is not None:raise ValueError()
                result={'challenge_ref':plan['challenge_ref'],'expires_at':event['expires_at'],'verified':False}
            else:
                if (old is None or old['state']!='recovery-email-pending' or old['challenge_ref']!=plan['challenge_ref']
                        or old['context_digest']!=digest(context) or old['binding']!=email
                        or not old['updated_at']<=now<old['expires_at'] or old['attempts']>=5):raise ValueError()
                deadline=old['expires_at']
                code=self.take(input_ref=plan['input_ref'],authorize=authorize)
                if type(code) is not bytearray or len(code)!=8 or any(value<48 or value>57 for value in code):raise ValueError()
                message=self._message(old,code)
                try:tag=self.mac(key_ref=self.verifier_key,purpose='recovery-email-otp',message=message,authorize=authorize)
                finally:message[:]=b'\0'*len(message)
                if type(tag) is not bytes or len(tag)!=32:raise ValueError()
                valid=hmac.compare_digest(tag.hex(),old['verifier_tag']);now=current(email)
                event={**old,'operation_id':operation['request_id'],'updated_at':now,'attempts':old['attempts']+1}
                event['state']='recovery-email-spent-or-uncertain' if valid else ('recovery-email-locked' if event['attempts']>=5 else 'recovery-email-pending')
                payload=None
                if valid:
                    payload=dict(protocol='imortal-recovery-email-proof-v1',issuer_fingerprint=self.pin,
                        proof_ref=context['email_proof_ref'],grant_ref=context['evidence_ref'],subject_digest=digest(subject),
                        registration_ref=context['registration_ref'],target_device_ref=context['target']['device_ref'],
                        target_fingerprint=context['target']['public_key_fingerprint'],target_revision=context['target']['revision'],
                        action=context['action'],plan_digest=context['plan_digest'],recovery_ref=pending['request_ref'],
                        email_binding_digest=email['binding_digest'],email_revision=email['revision'],
                        issued_at=now,expires_at=min(now+self.proof_ttl,old['expires_at'],pending['expires_at']))
                    if payload['expires_at']<=now:raise ValueError()
                    deadline=payload['expires_at']
                    event['payload_digest']=digest(payload)
                def update(rows):
                    current(email)
                    if rows.get(slot)!=old or not old['issued_at']<=authorize()<old['expires_at']:raise ValueError()
                    return event
                # Persist the attempt/spent state BEFORE asking for a signature.
                self.journal._append(update)
                result={'verified':False}
                if valid:
                    signature=self.sign(issuer_fingerprint=self.pin,purpose='recovery-email-proof',
                        digest=hashlib.sha256(EMAIL_DOMAIN+canonical(payload)).digest(),authorize=authorize)
                    _verify(self.key,EMAIL_DOMAIN+canonical(payload),signature)
                    result={'payload':payload,'signature':signature}
            def final():
                now=current(email)
                if self.journal.current(slot)!=event or not event['issued_at']<=now<event['expires_at']:raise ValueError()
                if plan['action']=='verify' and payload is not None and now>=payload['expires_at']:raise ValueError()
                authorize()
            final();completed_digest=digest(event)
            self.authority.finish(operation,result_digest=completed_digest);completed=completed_digest
            final();return result
        except Exception:
            if operation is not None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('RECOVERY_EMAIL_DENIED_OR_UNCERTAIN') from None
        finally:
            if type(code) is bytearray:code[:]=b'\0'*len(code)

    @staticmethod
    def _message(event,code):
        prefix=canonical({name:event[name] for name in ('challenge_ref','context_digest','binding','issued_at','expires_at')})
        return bytearray(b'I-MORTAL:RECOVERY-EMAIL-OTP:V1\n'+prefix+b'\n')+code


class ProtectedRecoveryEmailQuota:
    """Anchored rolling reservations; no OTP, email address or credential data.

    Dedicated pilot stream; not an indexed million-user/HA quota backend.
    Reservations remain spent after failed/uncertain delivery or cancellation.
    """
    def __init__(self, *, journal, reserved_streams, clock,
                 account_hourly_limit, global_daily_limit):
        try:
            if (type(journal) is not AuthorizationJournal or journal.db is None
                    or type(reserved_streams) is not tuple or len(reserved_streams)<4
                    or not callable(clock)):raise ValueError()
            # Validate exact primitive references before hashing or membership.
            # A trusted object type does not validate its mutable stream field.
            _ref(journal.stream)
            for value in reserved_streams:_ref(value)
            if len(set(reserved_streams))!=len(reserved_streams) or journal.stream in reserved_streams:raise ValueError()
            if (type(account_hourly_limit) is not int or not 1<=account_hourly_limit<=20
                    or type(global_daily_limit) is not int or not account_hourly_limit<=global_daily_limit<=500):raise ValueError()
            self.journal,self.clock=journal,clock
            self.account_limit,self.global_limit=account_hourly_limit,global_daily_limit
            self.policy=digest({'protocol':'imortal-recovery-email-quota-policy-v1',
                'account_window_seconds':3600,'global_window_seconds':86400,
                'minimum_interval_seconds':60,'account_limit':account_hourly_limit,'global_limit':global_daily_limit})
            self._reserved=reserved_streams
            self._pins=(journal,clock,account_hourly_limit,global_daily_limit,self.policy,reserved_streams)
            self._journal_pins=(journal.db,journal.anchor,journal.path,journal.stream)
        except Exception:raise CustodyDenied('PROTECTED_RECOVERY_EMAIL_QUOTA_REQUIRED') from None

    def reserve(self, *, account_ref, registration_ref, challenge_ref, authorize):
        observed=-1;expected=None
        try:
            pins=self._pins
            journal_pins=self._journal_pins
            def profile():
                if (type(pins) is not tuple or len(pins)!=6 or self._pins is not pins
                    or type(self.account_limit) is not int or type(self.global_limit) is not int
                    or any(a is not b for a,b in zip(
                        (self.journal,self.clock,self.account_limit,self.global_limit,self.policy,self._reserved),pins))):raise ValueError()
                if (type(journal_pins)is not tuple or len(journal_pins)!=4
                    or self._journal_pins is not journal_pins or type(self.journal.stream)is not str
                    or any(a is not b for a,b in zip(
                        (self.journal.db,self.journal.anchor,self.journal.path,self.journal.stream),journal_pins))):raise ValueError()
            profile()
            journal,clock=pins[:2]
            for value in (account_ref,registration_ref,challenge_ref):_ref(value)
            if not callable(authorize):raise ValueError()
            account=digest({'protocol':'imortal-recovery-email-quota-account-v1','account_ref':account_ref})
            slot=digest({'protocol':'imortal-recovery-email-quota-reservation-v1','challenge_ref':challenge_ref})
            def current():
                nonlocal observed
                profile()
                # A live protected operation authorizer raises on failure. It is
                # not a caller-supplied boolean approval or a cached readiness bit.
                value=authorize()
                profile()
                if value is not None and type(value) is not int:raise ValueError()
                now=clock()
                profile()
                if type(now) is not int or not max(0,observed)<=now<2**63-86400:raise ValueError()
                observed=now
                return now
            current()
            def make(rows):
                nonlocal expected
                # Validate/detach the public projection before membership,
                # equality or iteration can dispatch custom object hooks.
                rows=snapshot_public_json(rows)
                if type(rows) is not dict:raise ValueError()
                now=current();account_rows=[];daily=0
                if slot in rows:raise ValueError()
                for row_slot,row in rows.items():
                    if (type(row) is not dict or set(row)!={'request_id','state','policy_digest','account_slot','reserved_at'}
                            or row['state']!='recovery-email-delivery-reserved' or row['policy_digest']!=self.policy
                            or type(row['reserved_at']) is not int or not 0<=row['reserved_at']<=now):raise ValueError()
                    _ref(row['request_id']);_ref(row['account_slot'])
                    if row_slot!=row['request_id']:raise ValueError()
                    if row['reserved_at']>now-86400:daily+=1
                    if row['account_slot']==account:account_rows.append(row['reserved_at'])
                if (daily>=self.global_limit or sum(at>now-3600 for at in account_rows)>=self.account_limit
                        or any(now<at+60 for at in account_rows)):raise ValueError()
                now=current()
                expected=dict(request_id=slot,state='recovery-email-delivery-reserved',policy_digest=self.policy,
                    account_slot=account,reserved_at=now)
                # Retain an independent expected record: storage must not rewrite
                # the record and then acknowledge its own substituted readback.
                return dict(expected)
            event=snapshot_public_json(journal._append(make));current()
            if expected is None or event!=expected:raise ValueError()
            if snapshot_public_json(journal.current(slot))!=expected:raise ValueError()
            current()
            # None is the recovery service's explicit acknowledgement contract.
            return None
        except Exception:raise CustodyDenied('RECOVERY_EMAIL_QUOTA_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
