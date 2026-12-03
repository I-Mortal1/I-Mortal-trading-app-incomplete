"""Encrypted account/email reservation and atomic one-use verification state.

Bounded integration backend: independent root/CAS, protected MAC and delivery
providers are mandatory. No real email transport, session or wallet is enabled.
"""
from copy import deepcopy
import hmac
import os
import secrets
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .email_identity import normalize_email
from .private_records import RecordScope


class ProtectedEmailVerification:
    def __init__(self, *, journal, authority, codec, resolve_scope, input_registry,
                 lookup_mac, verifier_mac, lookup_key_ref, verifier_key_ref,
                 delivery, attempts, clock):
        self.journal, self.authority, self.codec = journal, authority, codec
        self.resolve_scope, self.inputs = resolve_scope, input_registry
        self.lookup_mac, self.verifier_mac = lookup_mac, verifier_mac
        self.lookup_key = hex_digest(lookup_key_ref); self.verifier_key = hex_digest(verifier_key_ref)
        if self.lookup_key==self.verifier_key:raise CustodyDenied('SEPARATE_EMAIL_MAC_ROLES_REQUIRED')
        self.delivery, self.attempts, self.clock = delivery, attempts, clock

    @staticmethod
    def slot(account):
        return digest({'protocol':'imortal-email-account-slot-v1', 'account_ref':hex_digest(account)})

    @staticmethod
    def describe(*, subject, action, revision, intent_ref, registration_ref):
        try:
            subject,action,revision,intent_ref,registration_ref=snapshot_public_json([subject,action,revision,intent_ref,registration_ref])
            if type(subject) is not dict or set(subject) != {'account_ref','device_ref','session_ref','grant_ref'}:
                raise ValueError()
            for value in [*subject.values(), intent_ref, registration_ref]: hex_digest(value)
            if type(action) is not str or action not in {'register','resend','verify','status'} or type(revision) is not int or not 1 <= revision < 2**63:
                raise ValueError()
            return {'protocol':'imortal-email-operation-v1', 'subject_digest':digest(subject),
                    'account_ref':subject['account_ref'], 'device_ref':subject['device_ref'],
                    'registration_ref':registration_ref, 'action':action, 'revision':revision, 'intent_ref':intent_ref}
        except Exception:
            raise CustodyDenied('INVALID_EMAIL_OPERATION') from None

    def _now(self, minimum=0):
        value=self.clock()
        if type(value) is not int or not minimum <= value < 2**63-3600:
            raise CustodyDenied('EMAIL_TRUSTED_TIME_REQUIRED')
        return value

    def _scope(self, account, revision):
        scope=self.resolve_scope(account,revision)
        if type(scope) is not RecordScope or type(scope.purpose) is not str or type(scope.revision) is not int or scope.purpose!='profile' or scope.revision!=revision:
            raise CustodyDenied('EMAIL_PROFILE_SCOPE_REQUIRED')
        scope.validate();return scope

    def _load(self, account):
        event=self.journal.current(self.slot(account))
        if event is None:return None,None
        commit=self.authority.journal.current(event.get('operation_id'))
        if (event.get('state')!='email-identity' or event.get('account_ref')!=account
                or event.get('lookup_key_ref')!=self.lookup_key or not commit
                or commit['state']!='signed' or commit['signature_digest']!=digest(event)):
            raise CustodyDenied('EMAIL_RECORD_UNCERTAIN')
        profile=self.codec.open(self._scope(account,event['revision']),event['envelope'])
        if (profile['account_ref']!=account or profile['revision']!=event['revision']
                or profile['registration_ref']!=event['registration_ref']
                or profile['device_ref']!=event['device_ref']
                or normalize_email(profile['email'])!=profile['email']
                or type(profile['email_verified']) is not bool):
            raise CustodyDenied('INVALID_EMAIL_PROFILE')
        return event,profile

    def verified_for_registration(self, *, subject, registration_ref, revision, operation_id, authorize):
        # Internal protected composition only: a fresh parent registration root
        # operation must bind this exact evidence. No browser approval flags.
        hex_digest(registration_ref);hex_digest(operation_id)
        if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('EXACT_EMAIL_SUBJECT_REQUIRED')
        for value in subject.values():hex_digest(value)
        if type(revision) is not int or revision<1:return False
        authorize()
        event,profile=self._load(subject['account_ref'])
        if (event is None or event['device_ref']!=subject['device_ref']
                or event['registration_ref']!=registration_ref or event['revision']!=revision
                or event['operation_id']!=operation_id or not profile['email_verified']
                or profile['challenge']['state']!='consumed'):
            return False
        self._now(event['updated_at']);authorize()
        return self.journal.current(event['request_id'])==event

    @staticmethod
    def _mac(provider, key_ref, message, authorize):
        if provider is None:raise CustodyDenied('PROTECTED_EMAIL_MAC_REQUIRED')
        authorize()
        value=provider.mac(key_ref=key_ref,message=message,authorize=authorize)
        authorize()
        if type(value) is not bytes or len(value)!=32:raise CustodyDenied('INVALID_EMAIL_MAC')
        return value

    @staticmethod
    def code_message(challenge_id, account, email, code, expiry):
        # Fixed LF-delimited message, including a final LF, per frozen field order.
        return ('CONDOR_EMAIL_VERIFY_V1\n'+challenge_id+'\n'+account+'\n'+email+'\n'+code+'\n'+str(expiry)+'\n').encode('utf-8')

    def apply(self, *, plan, challenge, root_receipt):
        try:
            plan,challenge,root_receipt=snapshot_public_json([plan,challenge,root_receipt])
            subject=challenge['scope']['subject']
            if plan!=self.describe(subject=subject,action=plan['action'],revision=plan['revision'],
                                  intent_ref=plan['intent_ref'],registration_ref=plan['registration_ref']):raise ValueError()
            if challenge['scope']['operation']!=('record.read' if plan['action']=='status' else 'record.write'):raise ValueError()
        except Exception:raise CustodyDenied('EMAIL_ROOT_SCOPE_REQUIRED') from None
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        buffers=[];committed=None
        try:
            old,profile=self._load(plan['account_ref'])
            now=self._now(old['updated_at'] if old else 0)
            def authorize():
                if committed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=committed)
                self._now(now)
            authorize()
            if old is not None and any(old[key]!=plan[key] for key in ('account_ref','device_ref','registration_ref')):
                raise ValueError()
            if plan['action']=='status':
                if old is None or plan['revision']!=old['revision']:raise ValueError()
                result={'email_verified':profile['email_verified'],'revision':old['revision'],
                        'session_issued':False,'can_transact':False}
                authorize()
                if self.journal.current(old['request_id'])!=old:raise ValueError()
                self.authority.finish(operation,result_digest=digest(result));committed=digest(result)
                authorize()
                if self.journal.current(old['request_id'])!=old:raise ValueError()
                return result
            if (plan['action']=='register' and (old is not None or plan['revision']!=1)
                    or plan['action']!='register' and (old is None or plan['revision']!=old['revision']+1)):
                raise ValueError()
            if self.attempts is None or self.attempts.reserve(subject=deepcopy(subject),action=plan['action'],
                    intent_ref=plan['intent_ref'],now=now, authorize=authorize) is not True:raise ValueError()
            authorize()
            if self.inputs is None:raise ValueError()
            inputs=self.inputs.consume(plan=deepcopy(plan),subject=deepcopy(subject),authorize=authorize)
            if type(inputs) is not dict or any(type(key) is not str for key in inputs):raise ValueError()
            buffers.extend(value for value in inputs.values() if type(value) is bytearray)
            authorize()
            keys={'email'} if plan['action']=='register' else {'code'} if plan['action']=='verify' else set()
            if set(inputs)!=keys:raise ValueError()
            lookup_tag=old['lookup_tag'] if old else None
            if plan['action']=='register':
                if type(inputs['email']) not in (bytes,bytearray):raise ValueError()
                email=normalize_email(inputs['email'].decode('utf-8'))
                lookup_tag=self._mac(self.lookup_mac,self.lookup_key,
                    b'I-MORTAL/EMAIL-LOOKUP/V1\0'+email.encode('ascii'),authorize).hex()
                profile={'account_ref':plan['account_ref'],'registration_ref':plan['registration_ref'],
                         'device_ref':plan['device_ref'],'email':email,'email_verified':False,
                         'last_send':None,'window_start':now,'resends':0,'challenge':None,'revision':1}
            else:
                profile=deepcopy(profile)
            accepted=False;delivery_code=None
            if plan['action'] in {'register','resend'}:
                if profile['email_verified']:raise ValueError()
                if profile['last_send'] is not None and now-profile['last_send']<60:raise ValueError()
                if now-profile['window_start']>=3600:profile['window_start']=now;profile['resends']=0
                if plan['action']=='resend' and profile['resends']>=5:raise ValueError()
                if self.delivery is None:raise ValueError()
                delivery_code=f'{secrets.randbelow(100000000):08}'
                identifier=os.urandom(16).hex();expiry=now+900
                verifier=self._mac(self.verifier_mac,self.verifier_key,
                    self.code_message(identifier,plan['account_ref'],profile['email'],delivery_code,expiry),authorize)
                profile.update(last_send=now,resends=profile['resends']+(1 if plan['action']=='resend' else 0),
                    challenge={'id':identifier,'expires_at':expiry,'state':'pending','attempts':0,
                               'key_ref':self.verifier_key,'verifier':verifier.hex()})
            else:
                pending=profile['challenge']
                if pending is None or pending['state']!='pending' or profile['email_verified']:raise ValueError()
                pending['attempts']+=1
                if now>=pending['expires_at']:
                    pending['state']='expired'
                else:
                    raw=inputs['code']
                    if type(raw) not in (bytes,bytearray) or len(raw)>128:raise ValueError()
                    if len(raw)==8 and all(48<=c<=57 for c in raw):
                        candidate=self._mac(self.verifier_mac,pending['key_ref'],self.code_message(
                            pending['id'],plan['account_ref'],profile['email'],raw.decode('ascii'),pending['expires_at']),authorize)
                        accepted=hmac.compare_digest(candidate,bytes.fromhex(pending['verifier']))
                    if self._now(now)>=pending['expires_at']:accepted=False;pending['state']='expired'
                    elif accepted:pending['state']='consumed';profile['email_verified']=True
                    elif pending['attempts']>=5:pending['state']='locked'
            profile['revision']=plan['revision']
            scope=self._scope(plan['account_ref'],plan['revision'])
            if old:
                previous=self._scope(plan['account_ref'],old['revision'])
                if (scope.tenant_ref,scope.record_ref,scope.key_ref)!=(previous.tenant_ref,previous.record_ref,previous.key_ref):raise ValueError()
            envelope=self.codec.seal(scope,profile)
            event={'request_id':self.slot(plan['account_ref']),'state':'email-identity',
                   'account_ref':plan['account_ref'],'device_ref':plan['device_ref'],
                   'registration_ref':plan['registration_ref'],'revision':plan['revision'],
                   'lookup_tag':lookup_tag,'lookup_key_ref':self.lookup_key,'updated_at':self._now(now),
                   'operation_id':operation['request_id'],'envelope':envelope}
            def append(state):
                if state.get(event['request_id'])!=old:raise ValueError()
                for row in state.values():
                    if row.get('state')!='email-identity' or row.get('lookup_key_ref')!=self.lookup_key:
                        raise ValueError()  # Pin lookup epoch; no silent uniqueness reset.
                    if row['lookup_tag']==lookup_tag and row['account_ref']!=plan['account_ref']:raise ValueError()
                authorize();return event
            self.journal._append(append)
            self.authority.finish(operation,result_digest=digest(event));committed=digest(event)
            authorize()
            if self.journal.current(event['request_id'])!=event:raise ValueError()
            if delivery_code is not None:
                # Protected delivery must enforce a separate private-egress consent
                # and exact recipient/route, with no automatic write/send retry.
                if self.delivery.send(email=profile['email'],code=delivery_code,
                        challenge_id=profile['challenge']['id'],expires_at=profile['challenge']['expires_at'],
                        authorize=authorize) is not True:raise ValueError()
                authorize()
                if self.journal.current(event['request_id'])!=event:raise ValueError()
            return {'accepted':True if delivery_code is not None else bool(accepted),
                    'email_verified':profile['email_verified'],'revision':plan['revision'],
                    'session_issued':False,'can_transact':False}
        except Exception:
            # A delivery/readback failure cannot undo an already finalized root.
            if committed is None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('EMAIL_OPERATION_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            for value in buffers:value[:]=b'\0'*len(value)


class RegistrationEmailEvidence:
    """Bridge actual committed email proof to the registration lifecycle."""
    def __init__(self, *, email_directory, other_verifier=None):
        self.directory,self.other=email_directory,other_verifier

    def verify(self, *, action, subject, registration_ref, evidence, previous_status, now, authorize):
        if action!='verify-email':
            return self.other is not None and self.other.verify(action=action,subject=subject,
                registration_ref=registration_ref,evidence=evidence,previous_status=previous_status,
                now=now,authorize=authorize) is True
        if (previous_status!='pending-email' or type(evidence) is not dict
                or set(evidence)!={'email_revision','email_operation_id'}):
            return False
        return self.directory.verified_for_registration(subject=subject,registration_ref=registration_ref,
            revision=evidence['email_revision'],operation_id=evidence['email_operation_id'],authorize=authorize)
