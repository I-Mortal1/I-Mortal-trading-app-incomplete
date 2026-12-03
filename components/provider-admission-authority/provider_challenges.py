"""Provider-only durable claims over an externally anchored journal.

No listener, automatic enrollment, local anchor fallback, repair or retry.
The existing journal commits before independent CAS and quarantines ambiguity.
Operator issuance and runtime claiming require separate authenticated policies.
"""
from dataclasses import dataclass
import hashlib
import struct
from provider_authority import Request, AdmissionDenied, ProviderSigningApproval, WIRE, DOMAIN, MAX, _binding
from imortal_custody.common import canonical, digest, hex_digest, strict_json
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.google_hsm import VERSION

def challenge_stream(role, version, fingerprint):
    return digest({'protocol':'imortal-provider-challenges-v1','role':role,
                   'version':version,'fingerprint':fingerprint.hex()})

@dataclass(frozen=True)
class AnchoredProviderChallenges:
    journal: AuthorizationJournal
    role: int
    version: int
    fingerprint: bytes
    maximum_records: int
    authorize: object
    clock: object
    kms_version: object = None
    authorize_signing: object = None

    def __post_init__(self):
        try:
            if type(self.role) is not int or self.role not in (1,2) or type(self.version) is not int or not 1<=self.version<=MAX:
                raise ValueError()
            _binding(self.fingerprint)
            if self.kms_version is not None or self.authorize_signing is not None:
                if type(self.kms_version) is not str or not VERSION.fullmatch(self.kms_version) or not callable(self.authorize_signing):raise ValueError()
            if type(self.journal) is not AuthorizationJournal or self.journal.stream!=challenge_stream(self.role,self.version,self.fingerprint):
                raise ValueError()
            if type(self.maximum_records) is not int or not 1<=self.maximum_records<=4096 or not callable(self.authorize) or not callable(self.clock):
                raise ValueError()
            self._state(self.journal._current()[2])
        except Exception:
            raise AdmissionDenied('ANCHORED_PROVIDER_CHALLENGE_ENROLLMENT_REQUIRED') from None

    def _binding(self,request,peer):
        self._journal_binding()
        if type(request) is not Request or type(request.role) is not int or type(request.version) is not int or (request.role,request.version,request.fingerprint)!=(self.role,self.version,self.fingerprint):
            raise ValueError()
        _binding(peer)
        if type(request.started) is not int or not 0<=request.started<=MAX-15:
            raise ValueError()
        for value in (request.workload,request.role_binding,request.channel,request.nonce):_binding(value)
        return {'role':request.role,'version':request.version,'fingerprint':request.fingerprint.hex(),
                'workload':request.workload.hex(),'role_binding':request.role_binding.hex(),
                'channel':request.channel.hex(),'nonce':request.nonce.hex(),'started':request.started,'peer':peer.hex()}

    def _journal_binding(self):
        if type(self.journal) is not AuthorizationJournal or self.journal.stream!=challenge_stream(self.role,self.version,self.fingerprint):
            raise ValueError()

    @staticmethod
    def _id(binding):
        # A nonce cannot be rebound to another channel/workload for this peer/role.
        return digest({'peer':binding['peer'],'nonce':binding['nonce']})

    def _now(self,binding,expires):
        now=self.clock()
        if type(now) is not int or type(expires) is not int or not binding['started']<=now<expires<=binding['started']+15:
            raise ValueError()
        return now

    def _admit(self,phase,binding,expires,receipt):
        self._journal_binding()
        before=self._now(binding,expires)
        if self.authorize(phase,strict_json(canonical(binding)),expires,receipt) is not True:
            raise ValueError()
        if self._now(binding,expires)<before:raise ValueError()
        self._journal_binding()

    def _state(self,state):
        if len(state)>self.maximum_records:raise ValueError()
        for key,event in state.items():
            fields={'request_id','request_digest','state','binding','expires','receipt_digest'}
            if type(event) is not dict:raise ValueError()
            if event.get('state')=='provider-signing-claimed-v1':fields|={'kms_version','issued_at','authorization_digest'}
            if set(event)!=fields:
                raise ValueError()
            binding=event['binding']
            if type(binding) is not dict or set(binding)!={'role','version','fingerprint','workload','role_binding','channel','nonce','started','peer'}:
                raise ValueError()
            for name in ('fingerprint','workload','role_binding','channel','nonce','peer'):
                if hex_digest(binding[name])=='0'*64:raise ValueError()
            if (type(binding['role']) is not int or type(binding['version']) is not int or
                (binding['role'],binding['version'],binding['fingerprint'])!=(self.role,self.version,self.fingerprint.hex()) or
                type(binding['started']) is not int or not 0<=binding['started']<=MAX-15 or
                type(event['expires']) is not int or not binding['started']<event['expires']<=binding['started']+15 or
                key!=self._id(binding) or event['request_id']!=key or event['request_digest']!=digest(binding)):
                raise ValueError()
            if event['state']=='provider-challenge-issued-v1':
                if event['receipt_digest'] is not None:raise ValueError()
            elif event['state']=='provider-challenge-claimed-v1':
                hex_digest(event['receipt_digest'])
            elif event['state']=='provider-signing-claimed-v1':
                if event['expires']!=binding['started']+15:raise ValueError()
                if type(event['kms_version']) is not str or not VERSION.fullmatch(event['kms_version']) or (self.kms_version is not None and event['kms_version']!=self.kms_version):raise ValueError()
                if type(event['issued_at']) is not int or not binding['started']<=event['issued_at']<event['expires']:raise ValueError()
                hex_digest(event['authorization_digest'])
                packet=WIRE.pack(b'IMPAQ001',binding['role'],binding['version'],*[bytes.fromhex(binding[name]) for name in ('fingerprint','workload','role_binding','channel','nonce')],binding['started'])
                expected=hashlib.sha256(DOMAIN+packet[8:]+struct.pack('>QQI',event['issued_at'],event['expires'],1)).hexdigest()
                if event['receipt_digest']!=expected:raise ValueError()
            else:raise ValueError()
        return state

    def issue(self,request,peer,expires):
        """Operator-only preissuance. NEVER expose as an issuer request route."""
        try:
            binding=self._binding(request,peer);key=self._id(binding)
            self._admit('issue',binding,expires,None)
            def make(state):
                state=self._state(state)
                if key in state or len(state)>=self.maximum_records:raise ValueError()
                self._admit('issue',binding,expires,None)
                return {'request_id':key,'request_digest':digest(binding),'state':'provider-challenge-issued-v1',
                        'binding':binding,'expires':expires,'receipt_digest':None}
            event=self.journal._append(make)
            self._admit('issue-confirm',binding,expires,None)
            if self._state(self.journal._current()[2]).get(key)!=event:raise ValueError()
            return True
        except Exception:
            raise AdmissionDenied('PROVIDER_CHALLENGE_ISSUANCE_DENIED_OR_UNCERTAIN') from None

    def __call__(self,request,peer,receipt_digest,expires):
        try:
            binding=self._binding(request,peer);key=self._id(binding);receipt=_binding(receipt_digest).hex()
            self._admit('claim',binding,expires,receipt)
            def make(state):
                event=self._state(state).get(key)
                if not event or event['state']!='provider-challenge-issued-v1' or event['binding']!=binding or expires>event['expires']:
                    raise ValueError()
                self._admit('claim',binding,expires,receipt)
                return {**event,'state':'provider-challenge-claimed-v1','receipt_digest':receipt}
            event=self.journal._append(make)
            self._admit('claim-confirm',binding,expires,receipt)
            if self._state(self.journal._current()[2]).get(key)!=event:raise ValueError()
            return True
        except Exception:
            raise AdmissionDenied('PROVIDER_CHALLENGE_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    def claim_signing(self,kms_version,request,peer,receipt_digest,expires):
        """HSM-only terminal spend; never issues a challenge or repairs a journal.

        authorize_signing must independently approve KMS version, exact public
        binding, issuance time, expiry and digest and return a public proof. The
        existing authorize port also checks sign/sign-confirm currentness. The
        proof stays in memory; only its SHA-256 is journaled. Commit and independent
        anchor CAS precede returning it. Any ambiguity remains spent/quarantined.
        """
        try:
            if self.kms_version is None or not callable(self.authorize_signing) or type(kms_version) is not str or kms_version!=self.kms_version:raise ValueError()
            binding=self._binding(request,peer);key=self._id(binding);receipt=_binding(receipt_digest).hex()
            before=self._now(binding,expires)
            if expires!=request.started+15:raise ValueError()
            packet=WIRE.pack(b'IMPAQ001',request.role,request.version,request.fingerprint,request.workload,request.role_binding,request.channel,request.nonce,request.started)
            matches=[issued for issued in range(request.started,expires) if hashlib.sha256(DOMAIN+packet[8:]+struct.pack('>QQI',issued,expires,1)).digest()==receipt_digest]
            if len(matches)!=1 or matches[0]>before:raise ValueError()
            issued=matches[0];proof=None
            def make(state):
                nonlocal proof
                event=self._state(state).get(key)
                if not event or event['state']!='provider-challenge-claimed-v1' or event['binding']!=binding or event['expires']!=expires or event['receipt_digest']!=receipt:raise ValueError()
                self._admit('sign',binding,expires,receipt)
                if self._now(binding,expires)<before:raise ValueError()
                proof=self.authorize_signing(kms_version,strict_json(canonical(binding)),issued,expires,receipt_digest)
                if type(proof) is not bytes or not 1<=len(proof)<=8192 or self._now(binding,expires)<before:raise ValueError()
                return {**event,'state':'provider-signing-claimed-v1','kms_version':kms_version,'issued_at':issued,'authorization_digest':hashlib.sha256(proof).hexdigest()}
            event=self.journal._append(make)
            self._admit('sign-confirm',binding,expires,receipt)
            if self._now(binding,expires)<before or self._state(self.journal._current()[2]).get(key)!=event:raise ValueError()
            return ProviderSigningApproval(issued,proof)
        except Exception:
            raise AdmissionDenied('PROVIDER_SIGNING_CLAIM_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
