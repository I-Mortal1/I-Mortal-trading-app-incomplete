"""Account-scoped role guard composed into existing HSM provenance checks.

No enrollment, listener, private-key loading, token discovery, signing fallback,
retry or refund. All registry/claim/approval/clock ports require independent
deployment acceptance; fixtures do not establish that acceptance.
"""
from copy import deepcopy
from imortal_custody.common import CustodyDenied, hex_digest
from imortal_custody.google_hsm import GoogleHsmDigestSigner
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing

from execution_scope_schema import MANUAL_ACTIONS,AUTH_FIELDS

def _public_execution_record(value):
    # Validate BEFORE copying/comparing adapter data. No __deepcopy__, custom
    # container iteration, equality, hashing or descriptors may be invoked.
    fields={'account_ref','role','key_fingerprint','key_version','algorithm','policy_digest',
        'roles','owner_fingerprints','custody','hardware_profile','non_exportable','imported',
        'revision','expires_at'}
    if type(value) is not dict or len(value)!=len(fields) or any(type(k) is not str for k in value) or set(value)!=fields:raise ValueError()
    limits={'account_ref':64,'role':64,'key_fingerprint':64,'key_version':1024,
        'algorithm':64,'policy_digest':64,'custody':64,'hardware_profile':128}
    for field,maximum in limits.items():
        if type(value[field]) is not str or not 1<=len(value[field])<=maximum:raise ValueError()
    for field in ('non_exportable','imported'):
        if type(value[field]) is not bool:raise ValueError()
    for field in ('revision','expires_at'):
        if type(value[field]) is not int or not 1<=value[field]<2**63:raise ValueError()
    roles=value['roles'];owners=value['owner_fingerprints']
    if type(roles) is not list or len(roles)!=1 or type(roles[0]) is not str or not 1<=len(roles[0])<=64:raise ValueError()
    if type(owners) is not list or not 1<=len(owners)<=64 or any(type(v) is not str or len(v)!=64 for v in owners):raise ValueError()
    return {**value,'roles':list(roles),'owner_fingerprints':list(owners)}

def _role(registry,clock,account,role,fingerprint,version,algorithm,policy,profiles):
    before=clock()
    if type(before) is not int or not 0<=before<2**63:raise ValueError()
    record=_public_execution_record(registry.resolve_execution_key(account,fingerprint))
    fields={'account_ref','role','key_fingerprint','key_version','algorithm','policy_digest',
        'roles','owner_fingerprints','custody','hardware_profile','non_exportable','imported',
        'revision','expires_at'}
    expected={'account_ref':account,'role':role,'key_fingerprint':fingerprint,'key_version':version,
        'algorithm':algorithm,'policy_digest':policy,'custody':'scoped-tee-hsm'}
    if (type(record) is not dict or set(record)!=fields or any(record[k]!=v for k,v in expected.items())
        or record['roles']!=[role] or type(record['roles']) is not list
        or record['hardware_profile'] not in profiles or record['non_exportable'] is not True
        or record['imported'] is not False or type(record['revision']) is not int or record['revision']<1
        or type(record['expires_at']) is not int or record['expires_at']<=before):raise ValueError()
    owners=record['owner_fingerprints']
    if type(owners) is not list or not 1<=len(owners)<=64:raise ValueError()
    for owner in owners:
        if type(owner) is not str or hex_digest(owner)=='0'*64 or owner==fingerprint:raise ValueError()
    if len(set(owners))!=len(owners):raise ValueError()
    accounts=registry.accounts_for_key(fingerprint)
    if type(accounts) is not list or len(accounts)!=1 or type(accounts[0]) is not str or accounts[0]!=account or registry.is_system_identity(fingerprint) is not False:raise ValueError()
    if registry.is_current_execution_key(deepcopy(record),before) is not True:raise ValueError()
    after=clock()
    if type(after) is not int or after<before or after>=record['expires_at']:raise ValueError()
    return after

class ExecutionHsmSigner:
    """Sign-only wrapper; original account/device keys are never accepted."""
    __slots__=('_invoke','fingerprint','version','algorithm','public_key')
    def __init__(self,*,transport,version,algorithm,public_key_der,account_ref,role,policy_digest,
                 registry,clock,monotonic,hardware_profiles,authorize,claim_signing):
        try:
            if (type(public_key_der) is not bytes or not 1<=len(public_key_der)<=4096
                or any(type(v) is not str for v in (version,algorithm,account_ref,role,policy_digest))
                or role!='gateway' or type(hardware_profiles) is not frozenset or not hardware_profiles
                or any(type(p) is not str or not p or len(p)>128 for p in hardware_profiles)
                or not all(callable(f) for f in (clock,monotonic,authorize,claim_signing))
                or not all(callable(getattr(registry,n,None)) for n in ('resolve_execution_key','is_current_execution_key','accounts_for_key','is_system_identity'))):raise ValueError()
            account=hex_digest(account_ref);policy=hex_digest(policy_digest)
            if account=='0'*64 or policy=='0'*64:raise ValueError()
            # Constructor parses PUBLIC DER only and performs no network/private
            # operation. Execution signing is permanently retired below.
            metadata=GoogleHsmDigestSigner(transport=transport,version=version,algorithm=algorithm,
                public_key_der=public_key_der,verify_provenance=lambda *_:False)
            fingerprint=metadata.fingerprint
            def invoke(message_digest,authorization):
                require_accepted_treasury_jit_signing()
                # Permanent retirement: this is a single-HSM digest adapter,
                # not the independently controlled threshold execution path.
                raise CustodyDenied('INDEPENDENT_THRESHOLD_ADAPTER_REQUIRED')
            self._invoke=invoke;self.fingerprint=fingerprint;self.version=version;self.algorithm=algorithm;self.public_key=metadata.public_key
        except Exception:raise CustodyDenied('EXECUTION_SIGNING_ENROLLMENT_REQUIRED') from None
    def sign(self,message_digest,authorization):
        require_accepted_treasury_jit_signing()
        raise CustodyDenied('INDEPENDENT_THRESHOLD_ADAPTER_REQUIRED')
