"""Request-owned registration composition with the existing SNP/workload verifier.

No accepting verifier, quote issuer, key export or production listener. This
adapter must itself run in the enrolled workload behind its attested transport.
"""
from copy import deepcopy
import secrets
from .common import CustodyDenied,digest,hex_digest
from .google_snp import GoogleSnpTokenVerifier
from .operation_authority import UserOperationAuthority


class RegistrationTeeAuthority:
    def __init__(self, *, authority, verifier, collector, channel, clock):
        if (type(authority) is not UserOperationAuthority or type(verifier) is not GoogleSnpTokenVerifier
                or collector is None or channel is None or not callable(clock)
                or authority.policy!=verifier.policy):
            raise CustodyDenied('REGISTRATION_SNP_COMPOSITION_REQUIRED')
        self._authority,self._verifier=authority,verifier
        self._collector,self._channel,self._clock=collector,channel,clock
        self.journal,self.policy=authority.journal,authority.policy
        self._operation=None;self._challenge=None;self._last=-1
        # Profile rotation requires a new composition, never mutable rebinding.
        try:
            p=verifier.hardware.policy
            if (digest(p)!=verifier.hardware_policy_hash or p.get('Digest')!=self.policy
                    or p.get('WorkloadDigest')!=verifier.image or p.get('ChannelSPKIDigest')!=verifier.channel):raise ValueError()
            self._pinned_objects=self._objects()
            self._pinned_profile=self._profile()
        except Exception:raise CustodyDenied('REGISTRATION_SNP_COMPOSITION_REQUIRED') from None

    def _objects(self):
        v=self._verifier;a=self._authority;e=v.workload.enrollment
        return (a,v,self._collector,self._channel,self._clock,self.journal,a.journal,
                a.root,a.root.key,a.root.is_current,a.clock,v.hardware,v.workload,e,
                e.key,e.current,v.current,v.clock,getattr(e.key,'key',None),getattr(a.root.key,'key',None))

    def _profile(self):
        v=self._verifier;e=v.workload.enrollment
        def signature_profile(key):
            return tuple(getattr(key,k,None) for k in ('version','role','fingerprint'))
        return (self.policy,self._authority.policy,v.policy,v.image,v.channel,
                self.journal.stream,v.hardware_policy_hash,digest(v.hardware.policy),
                v.hardware.path,v.hardware.sha,e.trust_model,e.channel_profile,
                signature_profile(e.key),signature_profile(self._authority.root.key))

    def _assert_profile(self):
        try:
            objects=self._objects()
            if (len(objects)!=len(self._pinned_objects) or
                    any(current is not pinned for current,pinned in zip(objects,self._pinned_objects))
                    or self._profile()!=self._pinned_profile):raise ValueError()
        except Exception:raise CustodyDenied('REGISTRATION_TEE_PROFILE_CHANGED') from None

    def _now(self):
        now=self._clock()
        if type(now) is not int or not max(0,self._last)<=now<2**63-120:raise ValueError()
        self._last=now;return now

    def _verify(self, *, subject, nonce, request_digest, issued_at):
        try:
            subject=deepcopy(subject)
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for value in subject.values():hex_digest(value)
            def current():
                self._assert_profile()
                now=self._now()
                if (not issued_at<=now<issued_at+120 or self._authority.policy!=self.policy
                        or self._verifier.policy!=self.policy
                        or self._channel.current_spki_digest()!=self._verifier.channel
                        or self._channel.current_subject()!=subject):raise ValueError()
                return now
            self._assert_profile()
            binding={'protocol':'imortal-trading-attestation-v1','nonce':hex_digest(nonce),
                'request_digest':hex_digest(request_digest),'policy_digest':self.policy,
                'workload_digest':self._verifier.image,'channel_spki_digest':self._verifier.channel}
            token=self._collector.collect(binding=deepcopy(binding),issued_at=issued_at,now=current())
            result=self._verifier.verify(token,deepcopy(binding),now=current(),issued_at=issued_at)
            now=current()
            if (type(result) is not dict or result.get('platform')!='amd-sev-snp'
                    or result.get('binding_digest')!=digest(binding)
                    or type(result.get('expires_at')) is not int or not now<result['expires_at']):raise ValueError()
            return True
        except Exception:raise CustodyDenied('REGISTRATION_TEE_OR_CHANNEL_DENIED') from None

    def input_authorizer(self, *, subject, action):
        # No payload/password digest is exposed to attestation or cloud providers.
        if action not in {'create','verify','replace','rehash','register','resend'}:
            raise CustodyDenied('REGISTRATION_INPUT_ACTION_DENIED')
        subject=deepcopy(subject);nonce=secrets.token_hex(32);issued=self._now()
        request=digest({'protocol':'imortal-registration-input-v1','subject':subject,'action':action,'nonce':nonce})
        return lambda:self._verify(subject=subject,nonce=nonce,request_digest=request,issued_at=issued)

    def session_input_authorizer(self, *, subject, action):
        # A separate purpose binds native session input; no token/hash is sent
        # to the SNP collector, HSM, browser, log or other external provider.
        if action != 'validate':
            raise CustodyDenied('SESSION_INPUT_ACTION_DENIED')
        subject=deepcopy(subject);nonce=secrets.token_hex(32);issued=self._now()
        request=digest({'protocol':'imortal-session-input-v1','subject':subject,'action':action,'nonce':nonce})
        return lambda:self._verify(subject=subject,nonce=nonce,request_digest=request,issued_at=issued)

    def issue(self, **kwargs):
        try:
            if (set(kwargs)-{'subject','operation','resource_digest','workload_digest','policy_revision','grant_revision','execution_slot'}
                    or not {'subject','operation','resource_digest','workload_digest','policy_revision','grant_revision'}<=set(kwargs)):raise ValueError()
            kwargs=deepcopy(kwargs)
            if kwargs.get('operation') not in {'record.read','record.write'} or kwargs.get('workload_digest')!=self._verifier.image:
                raise ValueError()
            self._verify(subject=kwargs['subject'],nonce=secrets.token_hex(32),
                request_digest=digest({'protocol':'imortal-registration-challenge-v1','request':kwargs}),issued_at=self._now())
            return self._authority.issue(**kwargs)
        except Exception:raise CustodyDenied('REGISTRATION_TEE_ISSUANCE_DENIED') from None

    def consume(self, challenge, root_receipt, *, resource_digest):
        if self._operation is not None:raise CustodyDenied('REQUEST_OWNED_REGISTRATION_AUTHORITY_REQUIRED')
        try:
            challenge,root_receipt=deepcopy((challenge,root_receipt))
            if (challenge['scope']['operation'] not in {'record.read','record.write'}
                    or challenge['scope']['workload_digest']!=self._verifier.image):raise ValueError()
            self._check(challenge)
            operation=self._authority.consume(challenge,root_receipt,resource_digest=resource_digest)
            self._operation,self._challenge=deepcopy(operation),challenge
            self.revalidate(operation)
            return operation
        except Exception:
            if self._operation is not None:
                try:self._authority.finish(self._operation)
                except Exception:pass
            raise CustodyDenied('REGISTRATION_TEE_CONSUMPTION_DENIED') from None

    def _check(self,challenge):
        self._verify(subject=challenge['scope']['subject'],nonce=challenge['nonce'],
            request_digest=digest({'protocol':'imortal-registration-operation-v1','challenge':challenge}),
            issued_at=challenge['issued_at'])

    def _current(self,operation):
        if self._operation is None or operation!=self._operation:raise CustodyDenied('EXACT_REGISTRATION_CONTEXT_REQUIRED')
        self._check(self._challenge)

    def revalidate(self,operation):
        self._current(operation)
        return self._authority.revalidate(operation)

    def revalidate_completed(self,operation,*,result_digest):
        self._current(operation)
        return self._authority.revalidate_completed(operation,result_digest=result_digest)

    def finish(self,operation,*,result_digest=None):
        if result_digest is not None:self._current(operation)
        elif self._operation is None or operation!=self._operation:raise CustodyDenied('EXACT_REGISTRATION_CONTEXT_REQUIRED')
        # Recording denial remains possible after attestation/channel loss; it
        # cannot publish a success digest or grant a new capability.
        return self._authority.finish(operation,result_digest=result_digest)
