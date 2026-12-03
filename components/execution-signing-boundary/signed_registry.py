"""Public-verification-only execution registry client; no deployed service.

The authenticated, fixed-endpoint, allocation-bounded exchange and pinned current
revision must come from independently accepted native composition. No discovery,
HTTP listener, private keys, retries or signing capability are supplied here.
"""
from copy import deepcopy
import hashlib
import math
import secrets
import threading
from imortal_custody.common import CustodyDenied, canonical, hex_digest, strict_json
from imortal_custody.kms_resource import VERSION
from public_verification import _public, _signature

class SignedExecutionKeyRegistry:
    """Manual gateway registry port shared by all five clients' backend protocol."""
    __slots__=('_resolve','_query')
    def __init__(self,*,account_ref,key_fingerprint,key_version,algorithm,policy_digest,
                 client_binding_digest,hardware_profiles,registry_public_der,current_trust_public_der,
                 registry_epoch,trust_epoch,minimum_revision,exchange,clock,monotonic):
        try:
            for value in (account_ref,key_fingerprint,policy_digest,client_binding_digest):
                if type(value) is not str or hex_digest(value)=='0'*64:raise ValueError()
            if (type(key_version) is not str or len(key_version)>1024 or not VERSION.fullmatch(key_version)
                or type(algorithm) is not str or algorithm not in ('EC_SIGN_P256_SHA256','EC_SIGN_SECP256K1_SHA256')
                or type(hardware_profiles) is not frozenset or not 1<=len(hardware_profiles)<=32
                or any(type(p) is not str or not 1<=len(p)<=128 for p in hardware_profiles)
                or any(type(n) is not int or not 1<=n<2**63 for n in (registry_epoch,trust_epoch,minimum_revision))
                or not all(callable(p) for p in (exchange,clock,monotonic))
                or type(registry_public_der) is not bytes or type(current_trust_public_der) is not bytes
                or registry_public_der==current_trust_public_der):raise ValueError()
            registry_key=_public(registry_public_der);trust_key=_public(current_trust_public_der)
            authorities={hashlib.sha256(der).hexdigest() for der in (registry_public_der,current_trust_public_der)}
            if key_fingerprint in authorities:raise ValueError()
            lock=threading.Lock();local=threading.local();last_revision=minimum_revision-1;last_record=None;last_now=-1;generation=0
            def _fresh():
                state=getattr(local,'state',None)
                if state is None or state['generation']!=generation:raise ValueError()
                tick=monotonic();now=clock()
                if (type(tick) not in (int,float) or not math.isfinite(tick) or tick<state['tick'] or tick-state['started']>=5
                    or type(now) is not int or now<state['now'] or now>=state['expires']):
                    local.state=None;raise ValueError()
                if state['generation']!=generation or getattr(local,'state',None) is not state:raise ValueError()
                state['tick']=tick;state['now']=now;return state
            def _lookup(account,fingerprint):
                nonlocal last_revision,last_record,last_now,generation
                # Any failed refresh invalidates this thread's earlier snapshot.
                local.state=None
                if not lock.acquire(blocking=False):raise CustodyDenied('SIGNED_EXECUTION_REGISTRY_DENIED')
                try:
                    generation+=1
                    if type(account) is not str or account!=account_ref or type(fingerprint) is not str or fingerprint!=key_fingerprint:raise ValueError()
                    started=monotonic();now=clock()
                    if (type(started) not in (int,float) or not math.isfinite(started) or started<0
                        or type(now) is not int or not 0<=now<2**63 or now<last_now):raise ValueError()
                    request=dict(protocol='imortal-execution-key-registry-request-v1',account_ref=account_ref,
                        key_fingerprint=key_fingerprint,key_version=key_version,role='gateway',algorithm=algorithm,
                        policy_digest=policy_digest,client_binding_digest=client_binding_digest,nonce=secrets.token_hex(32),
                        registry_epoch=registry_epoch,trust_epoch=trust_epoch,minimum_revision=max(minimum_revision,last_revision))
                    wire=canonical(request)
                    if len(wire)>4096:raise ValueError()
                    raw=exchange(wire)
                    if type(raw) is not bytes or not 1<=len(raw)<=16384:raise ValueError()
                    envelope=strict_json(raw)
                    if (type(envelope) is not dict or set(envelope)!={'payload','registry_signature','trust_signature'}
                        or canonical(envelope)!=raw):raise ValueError()
                    payload=envelope['payload']
                    fields={'protocol','request_digest','registry_epoch','trust_epoch','record','accounts','system_identity','revoked','history_complete','issued_at','expires_at'}
                    if type(payload) is not dict or set(payload)!=fields:raise ValueError()
                    _signature(registry_key,envelope['registry_signature'],b'I-MORTAL:EXECUTION-REGISTRY:V1\0',payload)
                    _signature(trust_key,envelope['trust_signature'],b'I-MORTAL:EXECUTION-REGISTRY-TRUST:V1\0',payload)
                    if (payload['protocol']!='imortal-execution-key-registry-receipt-v1' or payload['request_digest']!=hashlib.sha256(wire).hexdigest()
                        or type(payload['registry_epoch']) is not int or payload['registry_epoch']!=registry_epoch
                        or type(payload['trust_epoch']) is not int or payload['trust_epoch']!=trust_epoch
                        or payload['accounts']!=[account_ref] or type(payload['accounts']) is not list
                        or payload['system_identity'] is not False or payload['revoked'] is not False or payload['history_complete'] is not True):raise ValueError()
                    record=payload['record'];fields={'account_ref','role','key_fingerprint','key_version','algorithm','policy_digest','roles','owner_fingerprints','custody','hardware_profile','non_exportable','imported','revision','expires_at'}
                    expected=dict(account_ref=account_ref,role='gateway',key_fingerprint=key_fingerprint,key_version=key_version,
                        algorithm=algorithm,policy_digest=policy_digest,custody='scoped-tee-hsm')
                    if (type(record) is not dict or set(record)!=fields or any(record[k]!=v for k,v in expected.items())
                        or record['roles']!=['gateway'] or type(record['roles']) is not list
                        or type(record['hardware_profile']) is not str or record['hardware_profile'] not in hardware_profiles
                        or record['non_exportable'] is not True or record['imported'] is not False
                        or type(record['revision']) is not int or not request['minimum_revision']<=record['revision']<2**63
                        or type(record['expires_at']) is not int or not now<record['expires_at']<2**63):raise ValueError()
                    owners=record['owner_fingerprints']
                    if type(owners) is not list or not 1<=len(owners)<=64:raise ValueError()
                    for owner in owners:
                        if type(owner) is not str or hex_digest(owner)=='0'*64 or owner==key_fingerprint or owner in authorities:raise ValueError()
                    if len(set(owners))!=len(owners):raise ValueError()
                    record_bytes=canonical(record)
                    if record['revision']==last_revision and last_record!=record_bytes:raise ValueError()
                    issued=payload['issued_at'];expires=payload['expires_at'];finished=monotonic();after=clock()
                    if (type(finished) not in (int,float) or not math.isfinite(finished) or finished<started or finished-started>=5
                        or type(after) is not int or after<now or after<last_now
                        or type(issued) is not int or type(expires) is not int or not 0<=issued<=after<expires<2**63
                        or after-issued>5 or not 0<expires-issued<=15 or after>=record['expires_at']):raise ValueError()
                    local.state=dict(generation=generation,record=record,record_bytes=record_bytes,started=started,tick=finished,now=after,expires=min(expires,record['expires_at']))
                    last_revision=record['revision'];last_record=record_bytes;last_now=after
                    return deepcopy(record)
                except Exception:
                    local.state=None;raise CustodyDenied('SIGNED_EXECUTION_REGISTRY_DENIED') from None
                finally:lock.release()
            def query(kind,value,now=None):
                try:
                    state=_fresh();record=state['record']
                    if kind=='current':
                        if type(value) is not dict or canonical(value)!=state['record_bytes'] or type(now) is not int or now>state['now'] or now<0:raise ValueError()
                        return True
                    if type(value) is not str or value!=key_fingerprint:raise ValueError()
                    return [account_ref] if kind=='accounts' else False
                except Exception:
                    local.state=None;raise CustodyDenied('SIGNED_EXECUTION_REGISTRY_DENIED') from None
            self._resolve=_lookup;self._query=query
        except Exception:raise CustodyDenied('SIGNED_EXECUTION_REGISTRY_ENROLLMENT_REQUIRED') from None
    def resolve_execution_key(self,account,fingerprint):return self._resolve(account,fingerprint)
    def accounts_for_key(self,fingerprint):return self._query('accounts',fingerprint)
    def is_system_identity(self,fingerprint):return self._query('system',fingerprint)
    def is_current_execution_key(self,record,now):return self._query('current',record,now)
