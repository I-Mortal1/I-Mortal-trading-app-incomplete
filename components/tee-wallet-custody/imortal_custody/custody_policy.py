"""Per-account public enrollment policy; not hardware proof or spending authority."""
import threading
from types import MethodType
from .common import CustodyDenied, hex_digest, snapshot_public_json

ROLES={'owner':'registered-device-only','device':'registered-device-only',
       'approval':'registered-device-only','recovery':'registered-device-only',
       'agent':'scoped-tee-hsm','gateway':'scoped-tee-hsm'}


class AccountAuthorityPolicy:
    __slots__=('registry','clock','policy','hardware','last','_time_lock')
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_ACCOUNT_AUTHORITY_CONFIGURATION')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_ACCOUNT_AUTHORITY_CONFIGURATION')
    def __init__(self, *, registry, clock, policy_digest, hardware_profiles):
        if any(hasattr(self,name) for name in AccountAuthorityPolicy.__slots__):
            raise CustodyDenied('IMMUTABLE_ACCOUNT_AUTHORITY_CONFIGURATION')
        if not all(callable(getattr(registry,k,None)) for k in ('resolve','resolve_owner_for_device','is_current','accounts_for_key','is_system_identity')) or not callable(clock) or type(hardware_profiles) is not frozenset or not hardware_profiles or any(type(p) is not str for p in hardware_profiles):
            raise CustodyDenied('ACCOUNT_AUTHORITY_REGISTRY_REQUIRED')
        policy=hex_digest(snapshot_public_json(policy_digest))
        object.__setattr__(self,'registry',registry);object.__setattr__(self,'clock',clock)
        object.__setattr__(self,'policy',policy);object.__setattr__(self,'hardware',hardware_profiles)
        object.__setattr__(self,'last',-1);object.__setattr__(self,'_time_lock',threading.Lock())

    def _now(self):
        clock,lock=self.clock,self._time_lock
        now=clock()
        if self.clock is not clock or self._time_lock is not lock:raise ValueError()
        if type(now) is not int or now<0:raise ValueError()
        with lock:
            if now<self.last:raise ValueError()
            object.__setattr__(self,'last',now)
        return now

    def _capture(self):
        return ((self.registry,self.clock,self.policy,self.hardware,self._time_lock),
                tuple(getattr(self.registry,name) for name in ('resolve','resolve_owner_for_device','is_current','accounts_for_key','is_system_identity')),
                snapshot_public_json(ROLES))

    def _unchanged(self, configuration):
        objects,methods,roles=configuration
        if type(objects) is not tuple or len(objects)!=5 or type(methods) is not tuple or len(methods)!=5:raise ValueError()
        if any(a is not b for a,b in zip(objects,(self.registry,self.clock,self.policy,self.hardware,self._time_lock))):raise ValueError()
        for actual,original in zip((getattr(self.registry,name) for name in ('resolve','resolve_owner_for_device','is_current','accounts_for_key','is_system_identity')),methods):
            if actual is original:continue
            if not(type(actual) is MethodType and type(original) is MethodType and actual.__self__ is original.__self__ and actual.__func__ is original.__func__):raise ValueError()
        if snapshot_public_json(ROLES)!=roles:raise ValueError()

    def verify_key(self, *, account_ref, role, fingerprint):
        try:
            configuration=self._capture()
            def checked_now():
                self._unchanged(configuration)
                value=self._now()
                self._unchanged(configuration)
                return value
            account_ref,role,fingerprint=snapshot_public_json([account_ref,role,fingerprint])
            hex_digest(account_ref);hex_digest(fingerprint)
            if type(role) is not str or role not in ROLES:raise ValueError()
            now=checked_now()
            p=snapshot_public_json(self.registry.resolve(account_ref,role,fingerprint))
            now=checked_now()
            expected={'account_ref':account_ref,'role':role,'key_fingerprint':fingerprint,
                      'custody':ROLES[role],'policy_digest':self.policy}
            if type(p) is not dict or set(p)!=set(expected)|{'hardware_profile','revision','expires_at'} or any(p[k]!=v for k,v in expected.items()):raise ValueError()
            if p['hardware_profile'] not in self.hardware or type(p['revision']) is not int or p['revision']<1 or type(p['expires_at']) is not int or p['expires_at']<=now:raise ValueError()
            accounts=snapshot_public_json(self.registry.accounts_for_key(fingerprint))
            now=checked_now()
            if now>=p['expires_at'] or accounts!=[account_ref]:raise ValueError()
            system=self.registry.is_system_identity(fingerprint)
            now=checked_now()
            if now>=p['expires_at'] or system is not False:raise ValueError()
            if self.registry.is_current(snapshot_public_json(p),now) is not True:raise ValueError()
            after=checked_now()
            if after>=p['expires_at']:raise ValueError()
            return True
        except Exception:
            raise CustodyDenied('ACCOUNT_AUTHORITY_POLICY_DENIED') from None

    def verify_context(self, context, gateway_fingerprint):
        try:
            configuration=self._capture()
            self._unchanged(configuration)
            context,gateway_fingerprint=snapshot_public_json([context,gateway_fingerprint])
            if type(context) is not dict or set(context)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for v in context.values():hex_digest(v)
            hex_digest(gateway_fingerprint)
            owner=snapshot_public_json(self.registry.resolve_owner_for_device(snapshot_public_json(context)))
            self._unchanged(configuration)
            if type(owner) is not dict or set(owner)!={'account_ref','device_ref','owner_fingerprint'} or owner['account_ref']!=context['account_ref'] or owner['device_ref']!=context['device_ref']:raise ValueError()
            self.verify_key(account_ref=context['account_ref'],role='owner',fingerprint=owner['owner_fingerprint'])
            self._unchanged(configuration)
            if owner['owner_fingerprint']==gateway_fingerprint:raise ValueError()
            self.verify_key(account_ref=context['account_ref'],role='gateway',fingerprint=gateway_fingerprint)
            self._unchanged(configuration)
            return True
        except Exception:
            raise CustodyDenied('ACCOUNT_AUTHORITY_POLICY_DENIED') from None
