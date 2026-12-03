"""Protected, committed-event recovery mail. No production providers or listener.

Only opaque references reach the anchored outbox. SMTP acceptance is not delivery.
Ambiguous submissions never auto-retry: SMTP offers no exactly-once delivery API.
"""
from copy import deepcopy
from datetime import datetime, timezone
import base64
import re
from email.message import EmailMessage
from imortal_custody.common import CustodyDenied, digest, hex_digest, snapshot_public_json
from imortal_custody.email_identity import normalize_email
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.registration_tee import RegistrationTeeAuthority
from imortal_custody.titan_email import ProtectedTitanVerificationDelivery, _PinnedSmtp, HOST, PORT, NO_REPLY

KINDS={'recovery-requested','account-recovered','wallet-recovered','recovery-cancelled'}
EVENT_FIELDS={'account_ref','registration_ref','recovery_ref','event_ref','kind','committed_at',
              'ready_at','account_commit_ref','wallet_finality_ref','wallet_frozen'}
REF_FIELDS={'account_ref','registration_ref','recovery_ref','event_ref','account_commit_ref','wallet_finality_ref'}
ZERO='0'*64


def _event(value,now):
    value=snapshot_public_json(value)
    if type(now) is not int or not 0<=now<2**63:raise ValueError()
    if type(value) is not dict or set(value)!=EVENT_FIELDS:raise ValueError()
    for name in REF_FIELDS:hex_digest(value[name])
    if (type(value['kind']) is not str or value['kind'] not in KINDS or type(value['committed_at']) is not int
        or not 0<=value['committed_at']<=now or type(value['ready_at']) is not int
        or not 0<=value['ready_at']<2**63 or type(value['wallet_frozen']) is not bool
        or value['account_commit_ref']==ZERO):raise ValueError()
    if value['kind']=='recovery-requested' and value['ready_at']<=value['committed_at']:raise ValueError()
    # Completion notices must describe a commit at or after the verified delay.
    # Independent event/finality verification remains mandatory.
    if value['kind'] in {'account-recovered','wallet-recovered'} and not 0<value['ready_at']<=value['committed_at']:raise ValueError()
    if value['kind']=='wallet-recovered' and value['wallet_finality_ref']==ZERO:raise ValueError()
    return deepcopy(value)


def _binding(value):
    value=snapshot_public_json(value)
    if (type(value) is not dict or set(value)!={'binding_digest','revision'}
        or type(value['revision']) is not int or not 1<=value['revision']<2**63):raise ValueError()
    hex_digest(value['binding_digest']);return deepcopy(value)


class ProtectedRecoveryNoticeOutbox:
    """Request-owned TEE/root-gated queue. Callbacks are protected composition, not RPC input.

    verified_event must independently verify completed account-root commits and,
    for wallet-recovered, finalized exact-chain/wallet evidence. No accepting default.
    A separately authorized worker may dispatch while the user's device is offline.
    """
    def __init__(self, *, journal, authority, reserved_streams, verified_event,
                 current_email_binding, resolve_recipient, send_notice, clock):
        try:
            if (type(journal) is not AuthorizationJournal or type(authority) is not RegistrationTeeAuthority
                or type(reserved_streams) is not tuple or len(reserved_streams)<2):raise ValueError()
            for stream in (*reserved_streams,journal.stream,authority.journal.stream):
                if type(stream) is not str:raise ValueError()
                hex_digest(stream)
            if (len(set(reserved_streams))!=len(reserved_streams)
                    or authority.journal.stream not in reserved_streams or journal.stream in reserved_streams
                    or authority.journal.path.resolve()==journal.path.resolve()):raise ValueError()
            if not all(callable(x) for x in (verified_event,current_email_binding,resolve_recipient,send_notice,clock)):raise ValueError()
        except Exception:raise CustodyDenied('PROTECTED_RECOVERY_NOTICE_PROVIDERS_REQUIRED') from None
        self.journal,self.authority=journal,authority
        self.source,self.binding,self.recipient,self.send,self.clock=verified_event,current_email_binding,resolve_recipient,send_notice,clock
        self._pins=(journal,authority,verified_event,current_email_binding,resolve_recipient,send_notice,clock)

    @staticmethod
    def describe(*,subject,event_ref,action,intent_ref):
        try:
            subject,event_ref,action,intent_ref=snapshot_public_json([subject,event_ref,action,intent_ref])
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for v in (*subject.values(),event_ref,intent_ref):hex_digest(v)
            if type(action) is not str or action not in {'enqueue','dispatch','status'}:raise ValueError()
            return dict(protocol='imortal-recovery-notice-operation-v1',subject=deepcopy(subject),event_ref=event_ref,action=action,intent_ref=intent_ref)
        except Exception:raise CustodyDenied('EXACT_RECOVERY_NOTICE_PLAN_REQUIRED') from None

    @staticmethod
    def slot(event_ref):return digest({'protocol':'imortal-recovery-notice-slot-v1','event_ref':hex_digest(event_ref)})

    def apply(self, *, plan, challenge, root_receipt):
        operation=None;completed=None;observed=-1
        try:
            plan=snapshot_public_json(plan)
            if type(plan) is not dict or plan!=self.describe(**{k:plan[k] for k in ('subject','event_ref','action','intent_ref')}):raise ValueError()
            pins=self._pins
            def ports_current():
                if (type(pins) is not tuple or len(pins)!=7 or self._pins is not pins
                    or any(a is not b for a,b in zip(pins,(self.journal,self.authority,self.source,self.binding,self.recipient,self.send,self.clock)))):
                    raise ValueError()
            ports_current()
            operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
            def current():
                nonlocal observed
                ports_current()
                if completed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=completed)
                now=self.clock()
                if type(now) is not int or not max(0,observed)<=now<2**63-900:raise ValueError()
                observed=now;return now
            current();event=_event(self.source(event_ref=plan['event_ref'],authorize=current),current())
            if event['event_ref']!=plan['event_ref'] or event['account_ref']!=plan['subject']['account_ref']:raise ValueError()
            def binding():
                current();v=_binding(self.binding(account_ref=event['account_ref'],registration_ref=event['registration_ref'],authorize=current));current();return v
            bound=binding();slot=self.slot(event['event_ref']);old=self.journal.current(slot)
            def verified():
                current()
                if _event(self.source(event_ref=event['event_ref'],authorize=current),current())!=event or binding()!=bound:raise ValueError()
            def append(row,previous):
                def make(rows):
                    verified()
                    if rows.get(slot)!=previous:raise ValueError()
                    return row
                self.journal._append(make);verified()
                if self.journal.current(slot)!=row:raise ValueError()
            if plan['action']=='enqueue':
                if old is None:
                    row=dict(request_id=slot,state='queued',event=event,email_binding=bound,updated_at=current())
                    append(row,None)
                else:
                    if old['event']!=event or old['email_binding']!=bound:raise ValueError()
                    row=old
            else:
                if old is None or old['event']!=event or old['email_binding']!=bound:raise ValueError()
                row=old
                if plan['action']=='dispatch' and old['state']=='queued':
                    # Commit the claim BEFORE contacting SMTP. A crash/lost reply
                    # leaves sending/uncertain, never an automatically retryable row.
                    row={**old,'state':'sending','updated_at':current()};append(row,old)
                    try:
                        email=self.recipient(account_ref=event['account_ref'],registration_ref=event['registration_ref'],email_binding=deepcopy(bound),authorize=current)
                        if normalize_email(email)!=email:raise ValueError()
                        verified()
                        if self.send(email=email,event=deepcopy(event),notice_ref=slot,expires_at=current()+900,authorize=verified) is not True:raise ValueError()
                        verified();next_row={**row,'state':'provider-accepted','updated_at':current()}
                    except Exception:
                        # No exception/provider text, address or code in persistence.
                        next_row={**row,'state':'uncertain','updated_at':current()}
                    append(next_row,row);row=next_row
            if row['state'] not in {'queued','sending','uncertain','provider-accepted'}:raise ValueError()
            verified();self.authority.finish(operation,result_digest=digest(row));completed=digest(row);verified()
            return {'notice_ref':slot,'status':row['state'],'inbox_delivery_confirmed':False,
                    'completion_email':({'queued':'queued','provider-accepted':'sent','sending':'unavailable','uncertain':'unavailable'}[row['state']] if event['kind']=='wallet-recovered' else 'not-queued')}
        except Exception:
            if operation is not None and completed is None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('RECOVERY_NOTICE_DENIED_OR_UNCERTAIN') from None


class ProtectedRecoveryMailDelivery(ProtectedTitanVerificationDelivery):
    """Fixed noreply sender, protected peer/secret/quota, fixed recovery templates only."""
    def send_code(self, *, email, code, purpose, challenge_id, expires_at, authorize):
        try:
            if (type(purpose) is not str or type(challenge_id) is not str
                or re.fullmatch('[0-9a-f]{32}',challenge_id) is None
                or type(expires_at) is not int or not 0<expires_at<2**63):raise ValueError()
            length=6 if purpose=='recovery-login' else 8 if purpose in {'recovery-request','recovery-completion'} else 0
            if type(code) is not bytearray or len(code)!=length or not length or any(c<48 or c>57 for c in code):raise ValueError()
            title={'recovery-login':'Verify your I-Mortal recovery login','recovery-request':'Approve your I-Mortal recovery request','recovery-completion':'Confirm your I-Mortal account recovery'}[purpose]
            body='Your I-Mortal '+purpose.replace('-',' ')+' code is '+code.decode('ascii')+'. It expires 15 minutes after issuance. Do not share it. If you did not request this, do not approve recovery. '
            return self._deliver(email=email,subject=title,body=body,mail_ref=challenge_id,expires_at=expires_at,authorize=authorize)
        except Exception:raise CustodyDenied('RECOVERY_CODE_DELIVERY_DENIED_OR_UNCERTAIN') from None

    def send_notice(self, *, email, event, notice_ref, expires_at, authorize):
        try:
            event=snapshot_public_json(event)
            if (type(notice_ref) is not str or type(expires_at) is not int
                or not 0<expires_at<2**63):raise ValueError()
            hex_digest(notice_ref);e=_event(event,self.clock())
            text={
                'recovery-requested':'A recovery request was committed for your I-Mortal account. Account recovery is eligible for review at '+datetime.fromtimestamp(e['ready_at'],timezone.utc).isoformat()+'. Additional wallet delays and network confirmation may apply.',
                'account-recovered':'Your I-Mortal account recovery was committed. The original owner-device authorization and its prior sessions have been revoked. Wallet recovery is a separate step; this email does not confirm wallet access.',
                'wallet-recovered':'Your supported wallet recovery has independently confirmed final on-chain evidence. Wallet spending remains subject to the separately verified freeze/unlock state. This notice does not grant trading or spending permission.',
                'recovery-cancelled':'Your I-Mortal account recovery request was cancelled. This notice does not confirm wallet unlocking.'}[e['kind']]
            text+=' Wallet freeze confirmed by this event: '+('active.' if e['wallet_frozen'] else 'not active.')+' Recovery reference: '+e['recovery_ref']+'. If this was not you, use Report issue or Send feedback in I-Mortal.'
            return self._deliver(email=email,subject='I-Mortal recovery notice',body=text,mail_ref=notice_ref[:32],expires_at=expires_at,authorize=authorize)
        except Exception:raise CustodyDenied('RECOVERY_NOTICE_DELIVERY_DENIED_OR_UNCERTAIN') from None

    def _deliver(self, *, email, subject, body, mail_ref, expires_at, authorize):
        password=None;auth=None;client=None;acquired=False;last=-1
        reserved=False;outcome_recorded=False
        try:
            if (type(subject) is not str or not 1<=len(subject)<=200
                or any(ord(c)<32 or ord(c)==127 for c in subject)
                or type(body) is not str or not 1<=len(body)<=16384 or '\x00' in body
                or type(mail_ref) is not str or re.fullmatch('[0-9a-f]{32}',mail_ref) is None
                or type(expires_at) is not int or not 0<expires_at<2**63
                or not callable(authorize) or normalize_email(email)!=email):raise ValueError()
            methods=self._assert_profile()
            release_password,authorize_mail,reserve_quota,record_outcome=methods
            route=self.route
            request={'protocol':'imortal-titan-recovery-egress-v1','host':HOST,'port':PORT,'sender':NO_REPLY,'recipient':email,
                     'challenge_id':mail_ref,'expires_at':expires_at,'peer_ip':route.peer_ip,'certificate_sha256':route.certificate_sha256,
                     'policy_digest':route.policy_digest,'credential_ref':route.credential_ref}
            def current():
                nonlocal last
                self._assert_profile(methods)
                if authorize() is False:raise ValueError()
                self._assert_profile(methods)
                now=self.clock()
                self._assert_profile(methods)
                if type(now) is not int or not max(0,last)<=now<expires_at or expires_at-now>900:raise ValueError()
                last=now
                if authorize_mail(request=deepcopy(request),now=now,authorize=authorize) is not True:raise ValueError()
                self._assert_profile(methods)
                if authorize() is False:raise ValueError()
                self._assert_profile(methods)
                after=self.clock()
                self._assert_profile(methods)
                if type(after) is not int or not last<=after<expires_at:raise ValueError()
                last=after
            current();acquired=self.slots.acquire(blocking=False)
            if not acquired:raise ValueError()
            if reserve_quota(credential_ref=route.credential_ref,challenge_id=mail_ref,now=last,authorize=current) is not True:raise ValueError()
            reserved=True
            current();password=release_password(credential_ref=route.credential_ref,host=HOST,port=PORT,sender=NO_REPLY,purpose='verification-mailbox',authorize=current)
            if type(password) is not bytearray or not 1<=len(password)<=512:raise ValueError()
            current();client=_PinnedSmtp(route,current);client.set_debuglevel(0)
            current();status,_=client.ehlo()
            if status!=250 or 'PLAIN' not in client.esmtp_features.get('auth','').upper().split():raise ValueError()
            current();auth=bytearray(b'\0'+NO_REPLY.encode('ascii')+b'\0');auth.extend(password)
            status,_=client.docmd('AUTH','PLAIN '+base64.b64encode(auth).decode('ascii'))
            if status!=235:raise ValueError()
            current();message=EmailMessage();message['From']='I-Mortal <'+NO_REPLY+'>';message['Reply-To']=NO_REPLY
            message['To']=email;message['Subject']=subject;message['Auto-Submitted']='auto-generated';message['X-Auto-Response-Suppress']='All'
            message['Message-ID']='<'+mail_ref+'@i-mortaltrading.com>'
            message.set_content(body+' This is an automated email; replies are not monitored. For support, use Send feedback in the app.')
            current()
            if client.send_message(message,from_addr=NO_REPLY,to_addrs=[email]):raise ValueError()
            current()
            if record_outcome(credential_ref=route.credential_ref,challenge_id=mail_ref,
                    outcome='accepted',authorize=current) is not True:raise ValueError()
            outcome_recorded=True
            current();return True
        except Exception:
            if reserved and not outcome_recorded:
                try:
                    record_outcome(credential_ref=route.credential_ref,challenge_id=mail_ref,
                        outcome='uncertain',authorize=current)
                except Exception:pass
            raise CustodyDenied('RECOVERY_SMTP_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            if client is not None:
                try:client.close()
                except Exception:pass
            for value in (password,auth):
                if type(value) is bytearray:value[:]=b'\0'*len(value)
            if acquired:self.slots.release()


class ProtectedRecoveryCodeMailAdapter:
    """Resolves the registered recipient inside the protected host, never from UI."""
    def __init__(self, *, current_email_binding, resolve_recipient, delivery, purpose):
        if (not callable(current_email_binding) or not callable(resolve_recipient)
            or type(delivery) is not ProtectedRecoveryMailDelivery
            or type(purpose) is not str or purpose not in {'recovery-login','recovery-request','recovery-completion'}):
            raise CustodyDenied('PROTECTED_RECOVERY_CODE_MAIL_REQUIRED')
        self.binding,self.recipient,self.delivery,self.purpose=current_email_binding,resolve_recipient,delivery,purpose
        self._pins=(current_email_binding,resolve_recipient,delivery,purpose)

    def deliver(self, *, account_ref, registration_ref, email_binding, challenge_ref, code, expires_at, authorize):
        try:
            account_ref,registration_ref,email_binding,challenge_ref,expires_at=snapshot_public_json(
                [account_ref,registration_ref,email_binding,challenge_ref,expires_at])
            if type(expires_at) is not int or not 0<expires_at<2**63 or not callable(authorize):raise ValueError()
            for v in (account_ref,registration_ref,challenge_ref):hex_digest(v)
            expected=_binding(email_binding)
            pins=self._pins
            def ports_current():
                if (type(pins) is not tuple or len(pins)!=4 or self._pins is not pins
                    or any(a is not b for a,b in zip(pins,(self.binding,self.recipient,self.delivery,self.purpose)))):
                    raise ValueError()
            def current():
                # Equality is callable-controlled; only the original objects
                # may remain installed in this protected composition.
                ports_current()
                if authorize() is False:raise ValueError()
                ports_current()
                if _binding(self.binding(account_ref=account_ref,registration_ref=registration_ref,authorize=authorize))!=expected:raise ValueError()
                ports_current()
                if authorize() is False:raise ValueError()
                ports_current()
            current();email=self.recipient(account_ref=account_ref,registration_ref=registration_ref,email_binding=deepcopy(expected),authorize=current);current()
            mail_ref=digest({'protocol':'imortal-recovery-code-mail-v1','purpose':self.purpose,'challenge_ref':challenge_ref})[:32]
            if self.delivery.send_code(email=email,code=code,purpose=self.purpose,challenge_id=mail_ref,expires_at=expires_at,authorize=current) is not True:raise ValueError()
            current()
            # Existing protected email-proof producer requires None on success.
            return None
        except Exception:raise CustodyDenied('RECOVERY_CODE_MAIL_DENIED_OR_UNCERTAIN') from None


class ProtectedRegisteredRecoveryRecipient:
    """Read the actual encrypted, root-committed registration email directory."""
    def __init__(self, *, email_directory):
        from imortal_custody.email_verification import ProtectedEmailVerification
        if type(email_directory) is not ProtectedEmailVerification:
            raise CustodyDenied('PROTECTED_REGISTERED_EMAIL_DIRECTORY_REQUIRED')
        self.directory=email_directory
        self._objects=(email_directory,email_directory.journal,email_directory.authority,email_directory.codec,email_directory.resolve_scope)

    def _read(self, *, account_ref, registration_ref, authorize):
        try:
            account_ref,registration_ref=snapshot_public_json([account_ref,registration_ref])
            hex_digest(account_ref);hex_digest(registration_ref)
            if not callable(authorize):raise ValueError()
            d=self.directory;objects=self._objects
            def objects_current():
                if (type(objects) is not tuple or len(objects)!=5 or self._objects is not objects
                    or self.directory is not d
                    or any(a is not b for a,b in zip(objects,(d,d.journal,d.authority,d.codec,d.resolve_scope)))):
                    raise ValueError()
            def current():
                objects_current()
                if authorize() is False:raise ValueError()
                objects_current()
            current();event,profile=d._load(account_ref);current()
            if (event is None or profile['registration_ref']!=registration_ref or profile['email_verified'] is not True
                or profile['challenge']['state']!='consumed'):raise ValueError()
            bound={'binding_digest':digest({'protocol':'imortal-registered-recovery-email-binding-v1',
                    'account_ref':account_ref,'registration_ref':registration_ref,'committed_record_digest':digest(event)}),'revision':event['revision']}
            # Hash the encrypted committed record, never a guessable bare email.
            current()
            if d.journal.current(event['request_id'])!=event:raise ValueError()
            current();return bound,profile['email']
        except Exception:raise CustodyDenied('REGISTERED_RECOVERY_RECIPIENT_DENIED') from None

    def current_email_binding(self, *, account_ref, registration_ref, authorize):
        return self._read(account_ref=account_ref,registration_ref=registration_ref,authorize=authorize)[0]

    def resolve_recipient(self, *, account_ref, registration_ref, email_binding, authorize):
        try:
            expected=_binding(email_binding)
            bound,email=self._read(account_ref=account_ref,registration_ref=registration_ref,authorize=authorize)
            if expected!=bound:raise ValueError()
            return email
        except Exception:raise CustodyDenied('REGISTERED_RECOVERY_RECIPIENT_DENIED') from None
