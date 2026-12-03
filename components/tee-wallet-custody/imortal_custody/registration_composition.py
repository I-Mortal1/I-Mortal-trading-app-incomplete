"""Explicit protected registration factory; no listener, deployment or keys.

Construct only inside the approved measured request host. Dependency injection
cannot establish hardware isolation or turn a callback into a production service.
"""
from dataclasses import dataclass
from copy import deepcopy
from types import MappingProxyType
import threading
from .common import CustodyDenied,digest,hex_digest
from .journal import AuthorizationJournal
from .private_records import PrivateRecordCodec,RecordScope
from .record_cipher import AttestedRecordCipher
from .registration_tee import RegistrationTeeAuthority
from .registration_lifecycle import RegistrationLifecycle
from .registration_public import public_registration_evidence
from .registration_progress import ProtectedRegistrationProgress
from .registration_consent import RegistrationConsentEvidence
from .email_identity import ProtectedEmailInputs
from .email_verification import ProtectedEmailVerification,RegistrationEmailEvidence
from .device_registry import ProtectedDeviceRegistry,RegistrationDeviceEvidence
from .password_inputs import ProtectedPasswordInputs
from .password_credentials import ProtectedPasswordCredentials
from .auth_attempts import ProtectedAuthAttempts


@dataclass(frozen=True)
class RegistrationProviders:
    codec: object
    scope_resolvers: object
    lookup_mac: object
    verifier_mac: object
    delivery: object
    platform_attestation: object
    bootstrap_wallet_verifier: object
    password_screening: object
    password_policy_authority: object


_FIELDS={
    'progress':('registration_ref','action','intent_ref'),
    'lifecycle':('registration_ref','action','revision','evidence_digest','intent_ref'),
    'email':('registration_ref','action','revision','intent_ref'),
    'password':('action','revision','intent_ref','policy_digest'),
    'device':('registration_ref','action','revision','intent_ref','platform','public_key_spki','evidence_digest','policy_digest'),
}
_ACTIONS={
    'progress':frozenset({'read'}),
    # Hardware provisioning and activation require a separately admitted
    # protected composition. Do not issue challenges for the retired steps.
    'lifecycle':frozenset({'begin','verify-email','read','disable'}),
    'email':frozenset({'register','resend','verify','status'}),
    'password':frozenset({'create','verify'}),
    'device':frozenset({'enroll','read','revoke'}),
}
_OUTPUTS={
    'progress':({'registration_ref','checkpoint_digest','lifecycle','email','password','device','next_step','automatic_retry_allowed','session_issued','can_transact'},),
    'lifecycle':({'registration_ref','revision','status','can_transact','wallet_owner_key_server_generated'},),
    'email':({'email_verified','revision','session_issued','can_transact'},
             {'accepted','email_verified','revision','session_issued','can_transact'}),
    'password':({'matched','rehash_required','session_issued','can_transact'},
                {'credential_stored','revision','session_issued','can_transact'}),
    'device':({'device_ref','revision','status','public_key_fingerprint','session_issued','can_transact','owner_key_server_generated'},),
}


class ProtectedRegistrationFactory:
    def __init__(self, *, authority, verifier, collector, channel, clock, journals,
                 providers, password_policies, current_password_policy, attempt_policies,
                 device_policy_digest, lookup_key_ref, verifier_key_ref, max_parallel_hashes):
        try:
            names={'lifecycle','email','password','device','password_attempts','email_attempts'}
            if (type(journals) is not dict or set(journals)!=names
                    or any(type(j) is not AuthorizationJournal or j.db is None for j in journals.values())
                    or type(providers) is not RegistrationProviders
                    or type(providers.bootstrap_wallet_verifier) is not RegistrationConsentEvidence
                    or not callable(getattr(providers.bootstrap_wallet_verifier.consent,'verified_for_registration',None))):raise ValueError()
            stores=[authority.journal,*journals.values()]
            if (len({j.stream for j in stores})!=len(stores)
                    or len({str(j.path.resolve()) for j in stores})!=len(stores)):raise ValueError()
            if (type(providers.codec) is not PrivateRecordCodec
                    or type(providers.codec.cipher) is not AttestedRecordCipher
                    or providers.codec.authorizer is None or providers.codec.cipher.release is None
                    or type(providers.scope_resolvers) is not dict
                    or set(providers.scope_resolvers)!={'lifecycle','email','password'}
                    or any(not callable(v) for v in providers.scope_resolvers.values())):raise ValueError()
            methods={'lookup_mac':('mac',),'verifier_mac':('mac',),'delivery':('send',),
                     'platform_attestation':('verify','is_current'),'bootstrap_wallet_verifier':('verify',),
                     'password_screening':('is_acceptable',),'password_policy_authority':('is_current',)}
            if any(not callable(getattr(getattr(providers,p),m,None)) for p,ms in methods.items() for m in ms):raise ValueError()
            if (type(attempt_policies) is not dict or set(attempt_policies)!={'password','email'}
                    or type(max_parallel_hashes) is not int or not 1<=max_parallel_hashes<=4):raise ValueError()
            self._root,self._verifier,self._collector,self._channel,self._clock=authority,verifier,collector,channel,clock
            self._journals=MappingProxyType(dict(journals));self._providers=providers
            self._resolvers=MappingProxyType(dict(providers.scope_resolvers))
            self._password_policies=dict(password_policies);self._password_policy=hex_digest(current_password_policy)
            self._device_policy=hex_digest(device_policy_digest)
            self._lookup_key,self._verifier_key=hex_digest(lookup_key_ref),hex_digest(verifier_key_ref)
            if self._lookup_key==self._verifier_key:raise ValueError()
            self._hash_budget=threading.BoundedSemaphore(max_parallel_hashes)
            self._attempts={}
            for namespace in ('password','email'):
                params=attempt_policies[namespace]
                if (type(params) is not dict or set(params)!={'window_seconds','account_limit','device_limit'}):raise ValueError()
                actions=frozenset({'create','verify','replace','rehash'} if namespace=='password' else {'register','resend','verify'})
                self._attempts[namespace]=ProtectedAuthAttempts(journal=journals[namespace+'_attempts'],namespace=namespace,
                    actions=actions,clock=clock,**params)
            self._password_inputs=ProtectedPasswordInputs(clock=clock)
            self._email_inputs=ProtectedEmailInputs(clock=clock)
            self._closed=False
            # Validate pinned authority/KDF composition without collecting a quote,
            # staging input, opening storage, hashing a password or creating a key.
            self._build()
        except Exception:raise CustodyDenied('PROTECTED_REGISTRATION_COMPOSITION_REQUIRED') from None

    def _gate(self):
        if self._closed:raise CustodyDenied('REGISTRATION_FACTORY_CLOSED')
        return RegistrationTeeAuthority(authority=self._root,verifier=self._verifier,
            collector=self._collector,channel=_FactoryChannel(self),clock=self._clock)

    def _scope(self,role,account,revision):
        scopes={k:resolve(account,revision) for k,resolve in self._resolvers.items()}
        for scope in scopes.values():
            if type(scope) is not RecordScope or type(scope.purpose) is not str or type(scope.revision) is not int or scope.purpose!='profile' or scope.revision!=revision:
                raise CustodyDenied('REGISTRATION_SCOPE_SEPARATION_REQUIRED')
            scope.validate()
        if len({(s.tenant_ref,s.record_ref) for s in scopes.values()})!=len(scopes):
            raise CustodyDenied('REGISTRATION_SCOPE_SEPARATION_REQUIRED')
        return scopes[role]

    def _build(self):
        gate=self._gate();p=self._providers
        email=ProtectedEmailVerification(journal=self._journals['email'],authority=gate,codec=p.codec,
            resolve_scope=lambda a,r:self._scope('email',a,r),input_registry=self._email_inputs,
            lookup_mac=p.lookup_mac,verifier_mac=p.verifier_mac,lookup_key_ref=self._lookup_key,
            verifier_key_ref=self._verifier_key,delivery=p.delivery,attempts=self._attempts['email'],clock=self._clock)
        device=ProtectedDeviceRegistry(journal=self._journals['device'],authority=gate,
            attestation=p.platform_attestation,policy_digest=self._device_policy,clock=self._clock)
        evidence=RegistrationDeviceEvidence(registry=device,other_verifier=RegistrationEmailEvidence(
            email_directory=email,other_verifier=p.bootstrap_wallet_verifier))
        lifecycle=RegistrationLifecycle(journal=self._journals['lifecycle'],authority=gate,codec=p.codec,
            resolve_scope=lambda a,r:self._scope('lifecycle',a,r),evidence_verifier=evidence,clock=self._clock)
        password=ProtectedPasswordCredentials(journal=self._journals['password'],authority=gate,codec=p.codec,
            resolve_scope=lambda a,r:self._scope('password',a,r),input_registry=self._password_inputs,
            attempts=self._attempts['password'],screening=p.password_screening,policy_authority=p.password_policy_authority,
            policies=self._password_policies,current_policy=self._password_policy,clock=self._clock,hash_budget=self._hash_budget)
        progress=ProtectedRegistrationProgress(authority=gate,lifecycle=lifecycle,email=email,password=password,device=device,clock=self._clock)
        return gate,{'lifecycle':lifecycle,'email':email,'password':password,'device':device,'progress':progress}

    def request(self):
        gate,services=self._build()
        return RegistrationRequest(gate=gate,services=services,factory=self)

    def stage(self, *, kind, subject, action, payload):
        try:
            if kind not in {'email','password'} or action not in _ACTIONS[kind]:raise ValueError()
            gate=self._gate()
            registry={'email':self._email_inputs,'password':self._password_inputs}[kind]
            return registry.stage(subject=subject,action=action,payload=payload,
                authorize=gate.input_authorizer(subject=subject,action=action))
        except Exception:raise CustodyDenied('PROTECTED_REGISTRATION_INPUT_DENIED') from None

    def close(self):
        self._closed=True
        self._password_inputs.close();self._email_inputs.close()
        # Storage/anchor lifecycle belongs to the protected host, not a request.


class RegistrationRequest:
    def __init__(self, *, gate, services, factory):self._gate,self._services,self._factory=gate,services,factory

    def describe(self, *, kind, subject, **fields):
        try:
            if kind not in _FIELDS or set(fields)!=set(_FIELDS[kind]) or fields['action'] not in _ACTIONS[kind]:raise ValueError()
            return self._services[kind].describe(subject=subject,**fields)
        except Exception:raise CustodyDenied('REGISTRATION_PLAN_DENIED') from None

    def issue(self, *, kind, subject, plan, policy_revision, grant_revision):
        try:
            if self._factory._closed:raise ValueError()
            public_registration_evidence(plan)
            if plan!=self.describe(kind=kind,subject=subject,**{k:plan[k] for k in _FIELDS[kind]}):raise ValueError()
            action=plan['action']
            read=(kind=='progress' or kind=='lifecycle' and action=='read' or kind=='email' and action=='status'
                  or kind=='password' and action=='verify' or kind=='device' and action=='read')
            return self._gate.issue(subject=subject,operation='record.read' if read else 'record.write',
                resource_digest=digest(plan),workload_digest=self._factory._verifier.image,
                policy_revision=policy_revision,grant_revision=grant_revision)
        except Exception:raise CustodyDenied('PROTECTED_REGISTRATION_CHALLENGE_DENIED') from None

    def apply(self, *, kind, **request):
        try:
            if (self._factory._closed or kind not in _FIELDS
                    or request['plan']['action'] not in _ACTIONS[kind]):raise ValueError()
            result=self._services[kind].apply(**request)
            if type(result) is not dict or not any(set(result)==keys for keys in _OUTPUTS[kind]):raise ValueError()
            if kind=='progress':
                sections={'lifecycle':{'status','revision'},'email':{'present','verified','revision','operation_id'},
                    'password':{'present','revision'},'device':{'status','current','revision','operation_id','public_key_fingerprint'}}
                for section,keys in sections.items():
                    if type(result[section]) is not dict or set(result[section])!=keys:raise ValueError()
                    public_registration_evidence(result[section])
                if result['automatic_retry_allowed'] is not False:raise ValueError()
            else:public_registration_evidence(result)
            if (result.get('can_transact') is not False or result.get('session_issued',False) is not False
                    or result.get('owner_key_server_generated',False) is not False
                    or result.get('wallet_owner_key_server_generated',False) is not False):raise ValueError()
            return deepcopy(result)
        except Exception:raise CustodyDenied('PROTECTED_REGISTRATION_DENIED_OR_UNCERTAIN') from None


class _FactoryChannel:
    def __init__(self,factory):self._factory=factory
    def current_spki_digest(self):
        if self._factory._closed:raise CustodyDenied('REGISTRATION_FACTORY_CLOSED')
        return self._factory._channel.current_spki_digest()
    def current_subject(self):
        if self._factory._closed:raise CustodyDenied('REGISTRATION_FACTORY_CLOSED')
        return self._factory._channel.current_subject()
