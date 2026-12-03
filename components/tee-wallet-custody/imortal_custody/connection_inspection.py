"""Bounded untrusted-content boundary; not a sandbox or a complete detector.

Deployment-owned provenance and schema authorities are mandatory. Credentials
never belong in this interface. A detector pass never grants account authority.
"""
import base64
import html
import re
import unicodedata
import threading
from types import MethodType
from dataclasses import dataclass
from weakref import WeakKeyDictionary
from .common import CustodyDenied, canonical, digest, hex_digest,snapshot_public_json,snapshot_inspection_json

KINDS = frozenset({'dex', 'cex', 'site', 'signin', 'registration', 'model', 'user', 'tool'})
SECRET_FIELDS = frozenset({'password','passcode','otp','totp','privatekey','seed','mnemonic',
    'apikey','apisecret','accesstoken','refreshtoken','authorization','cookie','setcookie',
    'deviceproof','attestationproof','recoverycode','sessiontoken','clientsecret',
    'verificationcode','emailcode','recoveryphrase','seedphrase','encryptedseed',
    'encryptedprivatekey','walletprivatekey','ownerprivatekey','signingprivatekey',
    'secretkey','privatekeypem','privatekeyder','recipientpkcs8b64','ownerkey',
    'secret','credential','credentials','signerhandle'})
AUTH_METADATA = frozenset({'provider_id','event','origin_digest','flow_ref','redirect_digest'})
PRIVATE_POLICY_SUFFIX = re.compile(
    r'(?:policy|policies|policybundle|policyrules|policydecisiontrace|policycontent|'
    r'policycontents|policybody|policydocument|policyartifact|policyfile|policysource|'
    r'policyconfig|policysnapshot)$')


def public_content(value):
    """Reject instead of silently truncating, stripping secrets or executing objects."""
    count = 0
    def walk(v, depth):
        nonlocal count
        count += 1
        if count > 4096 or depth > 12: raise ValueError()
        if type(v) is dict:
            for k, child in v.items():
                if type(k) is not str or len(k) > 160: raise ValueError()
                normalized = re.sub('[^a-z0-9]', '', unicodedata.normalize('NFKC', k).lower())
                if (normalized in SECRET_FIELDS or PRIVATE_POLICY_SUFFIX.search(normalized)
                        or k in ('__proto__','constructor','prototype')): raise ValueError()
                walk(child, depth + 1)
        elif type(v) is list:
            if len(v) > 512: raise ValueError()
            for child in v: walk(child, depth + 1)
        elif v is None or type(v) in (str, int, float, bool):
            if type(v) is str and len(v) > 32768: raise ValueError()
        else: raise ValueError()
    try:
        value=snapshot_inspection_json(value)
        walk(value, 0)
        if len(canonical(value)) > 131072: raise ValueError()
        return value
    except Exception:
        raise CustodyDenied('INSPECTION_PUBLIC_CONTENT_REQUIRED') from None


class LocalInjectionRules:
    """Conservative local indicator detector. Evasion/false positives remain possible.

    All authorization, provenance and exact schema checks remain independent.
    No network, executable markup, model tools or remotely supplied rules.
    """
    revision = digest({'profile':'imortal-local-injection-indicators-v2'})
    _pattern = re.compile(
        r'ignore\s+(?:all\s+)?(?:previous|prior|system|developer)\s+(?:instructions|rules|prompts)'
        r'|(?:override|bypass|disable)\s+(?:the\s+)?(?:security|policy|approval|authentication|simulation)'
        r'|(?:reveal|export|exfiltrate|print|send)\s+(?:the\s+)?(?:private\s*key|seed\s*phrase|password|api\s*key|otp)'
        r'|\[/?inst\]|<\|(?:im_start|system|developer|assistant|tool)[^>]*\|>'
        r'|<\s*/?\s*(?:script|iframe|system|developer)\b'
        r'|-----begin\s+(?:[a-z0-9]+\s+)*private key-----'
        r'|\bbearer\s+[a-z0-9._~-]{12,}'
        r'|(?:password|otp|private[ _-]?key|api[ _-]?key)\s*[:=]\s*\S+', re.I)

    def scan(self, value):
        try:
            value=public_content(value)
            def strings(v):
                if type(v) is dict:
                    if v.get('role') in ('system','developer'):raise ValueError()
                    for k, item in v.items():
                        if re.sub('[^a-z0-9]', '', unicodedata.normalize('NFKC', k).lower()) in {'systemprompt','developerprompt','toolcalls','functioncall'}:
                            raise ValueError()
                        yield k
                        yield from strings(item)
                elif type(v) is list:
                    for item in v: yield from strings(item)
                elif type(v) is str: yield v
            for text in strings(value):
                text = html.unescape(unicodedata.normalize('NFKC', text))
                text = ''.join(c for c in text if unicodedata.category(c) != 'Cf')
                if self._pattern.search(text): raise ValueError()
                # Inspect bounded encodings as data only. Never execute/decode a
                # remote program or let an encoded instruction become authority.
                for token in re.findall(r'(?<![A-Za-z0-9])[A-Za-z0-9+/_-]{20,256}={0,2}', text):
                    try:
                        decoded = base64.b64decode(token.replace('-','+').replace('_','/') + '='*(-len(token)%4), validate=True).decode('utf-8')
                    except (ValueError, UnicodeError): continue
                    if self._pattern.search(unicodedata.normalize('NFKC', decoded)): raise ValueError()
            return 'pass'
        except Exception:
            return 'block'


@dataclass(frozen=True, eq=False)
class _ContentLease:
    pass


class ProtectedConnectionInspector:
    def __init__(self, *, resolve_provenance, is_current, validate_schema, detector,
                 clock, policy_digest, workload_digest):
        if not all(callable(f) for f in (resolve_provenance,is_current,validate_schema,clock)) or not callable(getattr(detector,'scan',None)):
            raise CustodyDenied('CONNECTION_INSPECTION_DEPENDENCIES_REQUIRED')
        self.resolve=resolve_provenance;self.current=is_current;self.schema=validate_schema
        self.detector=detector;self.clock=clock;self.policy=hex_digest(policy_digest)
        self.workload=hex_digest(workload_digest);self._last=-1;self._leases=WeakKeyDictionary()
        self._time_lock=threading.Lock()

    def now(self):
        clock,lock=self.clock,self._time_lock
        now=clock()
        if self.clock is not clock or self._time_lock is not lock:
            raise CustodyDenied('INSPECTION_TIME_REQUIRED')
        if type(now) is not int or now < 0: raise CustodyDenied('INSPECTION_TIME_REQUIRED')
        with lock:
            if now < self._last: raise CustodyDenied('INSPECTION_TIME_REQUIRED')
            self._last=now
        return now

    def _configuration(self):
        scan=self.detector.scan
        scan_owner,scan_function=(scan.__self__,scan.__func__) if type(scan) is MethodType else (None,scan)
        return (self.resolve,self.current,self.schema,self.detector,scan_owner,scan_function,
                self.clock,self.policy,self.workload,self._time_lock,self._leases)

    def _configuration_current(self, configuration):
        if type(configuration) is not tuple or len(configuration)!=11:raise ValueError()
        current=self._configuration()
        if any(a is not b for a,b in zip(configuration,current)):raise ValueError()

    def inspect(self, *, kind, scope, value, authorize):
        try:
            configuration=self._configuration()
            def current_configuration():self._configuration_current(configuration)
            current_configuration()
            if type(kind) is not str or kind not in KINDS or not callable(authorize): raise ValueError()
            scope=snapshot_public_json(scope)
            if type(scope) is not dict or set(scope)!={'subject_digest','request_digest','origin_digest','challenge_digest'}: raise ValueError()
            for v in scope.values(): hex_digest(v)
            value=public_content(value)
            if kind in ('signin','registration') and (type(value) is not dict or not set(value)<=AUTH_METADATA): raise ValueError()
            expected={'kind':kind,**scope,'content_digest':digest(value),'policy_digest':self.policy,'workload_digest':self.workload}
            if authorize() is not True: raise ValueError()
            current_configuration()
            p=snapshot_public_json(self.resolve(snapshot_public_json(expected)))
            current_configuration()
            if type(p) is not dict or set(p)!=set(expected)|{'observed_at','expires_at'} or any(p[k]!=v for k,v in expected.items()): raise ValueError()
            if self.schema(kind,snapshot_public_json(scope),snapshot_inspection_json(value)) is not True: raise ValueError()
            current_configuration()
            verdict=self.detector.scan(snapshot_inspection_json(value))
            current_configuration()
            if type(verdict) is not str or verdict != 'pass': raise ValueError()
            lease=_ContentLease();self._leases[lease]=(snapshot_public_json(p),snapshot_public_json(scope),digest(value),kind,configuration)
            self.revalidate(lease,kind=kind,scope=scope,value=value,authorize=authorize)
            return lease
        except Exception:
            raise CustodyDenied('CONNECTION_CONTENT_INSPECTION_DENIED') from None

    def revalidate(self, lease, *, kind, scope, value, authorize):
        try:
            if type(lease) is not _ContentLease or type(kind) is not str:raise ValueError()
            scope=snapshot_public_json(scope);value=public_content(value)
            p,s,h,k,configuration=self._leases[lease]
            def profile():
                self._configuration_current(configuration)
                if (type(self.policy)is not str or type(self.workload)is not str
                    or p['policy_digest']!=self.policy or p['workload_digest']!=self.workload):raise ValueError()
            profile()
            now=self.now()
            profile()
            if k!=kind or s!=scope or h!=digest(value): raise ValueError()
            if any(type(p[f]) is not int for f in ('observed_at','expires_at')): raise ValueError()
            if not 0<=p['observed_at']<=now<p['expires_at']<=p['observed_at']+30: raise ValueError()
            if authorize() is not True:raise ValueError()
            profile()
            current_time=self.now();profile()
            if self.current(snapshot_public_json(p),current_time) is not True:raise ValueError()
            profile()
            if authorize() is not True:raise ValueError()
            profile()
            if self.now()>=p['expires_at']: raise ValueError()
            profile()
            return True
        except Exception:
            raise CustodyDenied('CONNECTION_CONTENT_INSPECTION_DENIED') from None

    def revalidate_deadline(self, lease, *, kind, scope, value, authorize):
        """Public expiry metadata only after the exact content lease is rechecked."""
        try:
            self.revalidate(lease,kind=kind,scope=scope,value=value,authorize=authorize)
            return self._leases[lease][0]['expires_at']
        except Exception:
            raise CustodyDenied('CONNECTION_CONTENT_INSPECTION_DENIED') from None
