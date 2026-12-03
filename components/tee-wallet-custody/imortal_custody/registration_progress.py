"""Read-only registration progress, never repair or authentication authority."""
from copy import deepcopy
from .common import CustodyDenied,digest,hex_digest


class ProtectedRegistrationProgress:
    def __init__(self, *, authority, lifecycle, email, password, device, clock):
        self.authority=authority
        self.lifecycle,self.email,self.password,self.device=lifecycle,email,password,device
        self.clock=clock

    @staticmethod
    def describe(*, subject, registration_ref, action, intent_ref):
        try:
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
                raise ValueError()
            for value in [*subject.values(),registration_ref,intent_ref]:hex_digest(value)
            if action!='read':raise ValueError()
            return {'protocol':'imortal-registration-progress-v1','subject_digest':digest(subject),
                'account_ref':subject['account_ref'],'device_ref':subject['device_ref'],
                'registration_ref':registration_ref,'action':action,'intent_ref':intent_ref}
        except Exception:raise CustodyDenied('INVALID_REGISTRATION_PROGRESS_PLAN') from None

    def apply(self, *, plan, challenge, root_receipt):
        try:
            plan,challenge,root_receipt=deepcopy((plan,challenge,root_receipt))
            subject=challenge['scope']['subject']
            if (plan!=self.describe(subject=subject,registration_ref=plan['registration_ref'],
                    action=plan['action'],intent_ref=plan['intent_ref']) or challenge['scope']['operation']!='record.read'):
                raise ValueError()
        except Exception:raise CustodyDenied('REGISTRATION_PROGRESS_ROOT_REQUIRED') from None
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        committed=None;observed=[0]
        try:
            def authorize():
                if committed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=committed)
                now=self.clock()
                if type(now) is not int or not observed[0]<=now<2**63:raise ValueError()
                observed[0]=now
            authorize()
            account,device=plan['account_ref'],plan['device_ref']
            life=self.lifecycle._load(account);authorize()
            mail,mail_profile=self.email._load(account);authorize()
            credential=self.password._committed_event(account);authorize()
            enrolled=self.device._load(device);authorize()
            records={'lifecycle':life,'email':mail,'password':credential,'device':enrolled}
            for role,event in records.items():
                if event is None:continue
                if event['account_ref']!=account or event['updated_at']>observed[0]:raise ValueError()
                if role!='password' and (event['device_ref']!=device or event['registration_ref']!=plan['registration_ref']):
                    raise ValueError()
            if life:
                profile=self.lifecycle.codec.open(self.lifecycle._scope(account,life['revision']),life['envelope'])
                if any(profile[k]!=life[k] for k in ('account_ref','device_ref','registration_ref','revision','status')):
                    raise ValueError()
                if life['status'] not in {'pending-email','email-verified','device-verified','wallet-confirmed','disabled'}:
                    raise ValueError()
                authorize()
            current_device=False
            if enrolled and enrolled['status']=='active':
                current_device=self.device.verified_for_registration(subject=subject,registration_ref=plan['registration_ref'],
                    revision=enrolled['revision'],operation_id=enrolled['operation_id'],authorize=authorize)
                authorize()
            next_step=self._next(life,mail_profile,credential,enrolled,current_device,observed[0])
            result={'registration_ref':plan['registration_ref'],'checkpoint_digest':digest(records),
                'lifecycle':{'status':life['status'] if life else 'absent','revision':life['revision'] if life else 0},
                'email':{'present':mail is not None,'verified':bool(mail_profile and mail_profile['email_verified']),
                         'revision':mail['revision'] if mail else 0,'operation_id':mail['operation_id'] if mail else None},
                'password':{'present':credential is not None,'revision':credential['revision'] if credential else 0},
                'device':{'status':enrolled['status'] if enrolled else 'absent','current':current_device,
                          'revision':enrolled['revision'] if enrolled else 0,
                          'operation_id':enrolled['operation_id'] if enrolled else None,
                          'public_key_fingerprint':enrolled['public_key_fingerprint'] if enrolled else None},
                'next_step':next_step,'automatic_retry_allowed':False,'session_issued':False,'can_transact':False}
            def unchanged():
                authorize()
                for role,service,slot in (
                        ('lifecycle',self.lifecycle,self.lifecycle.slot(account)),('email',self.email,self.email.slot(account)),
                        ('password',self.password,self.password.slot(account)),('device',self.device,self.device.slot(device))):
                    if service.journal.current(slot)!=records[role]:raise ValueError()
                authorize()
            unchanged()
            self.authority.finish(operation,result_digest=digest(result));committed=digest(result)
            unchanged()
            return result
        except Exception:
            try:self.authority.finish(operation)
            except Exception:pass
            raise CustodyDenied('REGISTRATION_PROGRESS_DENIED_OR_UNCERTAIN') from None

    @staticmethod
    def _next(life,email,credential,device,current_device,now):
        if life is None:
            return 'reconciliation-required' if any(x is not None for x in (email,credential,device)) else 'begin-registration'
        state=life['status']
        if state=='disabled':return 'registration-disabled'
        if device is not None and not current_device:return 'device-review-required'
        if state!='pending-email' and not (email and email['email_verified']):return 'reconciliation-required'
        if state in {'device-verified','wallet-confirmed'} and device is None:return 'reconciliation-required'
        if credential is None:return 'create-password'
        if state=='pending-email':
            if email is None:return 'register-email'
            if email['email_verified']:return 'confirm-email-step'
            challenge=email['challenge']
            if challenge['state']!='pending' or now>=challenge['expires_at']:return 'request-new-email-code'
            return 'verify-email'
        if state in {'email-verified','device-verified'}:
            return 'device-review-required'
        return 'wallet-confirmed'
