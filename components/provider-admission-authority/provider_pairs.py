"""Atomic paired admission consumption; no transport or approving defaults.

Operator preissuance and authenticated, independently authorized consumption
are separate phases. A single anchored event spends BOTH role requests. This
ledger is distinct from each issuer's per-role pre-signing challenge claims.
"""
from dataclasses import dataclass
from provider_authority import Request, AdmissionDenied, MAX, _binding
from imortal_custody.common import canonical, digest, hex_digest, strict_json
from imortal_custody.journal import AuthorizationJournal

def pair_stream(realm,profiles):
    return digest({'protocol':'imortal-provider-pairs-v1','realm':realm.hex(),
                   'profiles':[[version,fp.hex()] for version,fp in profiles]})

@dataclass(frozen=True)
class AnchoredProviderPairs:
    journal: AuthorizationJournal
    realm: bytes
    profiles: tuple
    maximum_records: int
    authorize: object
    clock: object

    def __post_init__(self):
        try:
            _binding(self.realm)
            if type(self.profiles) is not tuple or len(self.profiles)!=2:raise ValueError()
            for profile in self.profiles:
                if type(profile) is not tuple or len(profile)!=2 or type(profile[0]) is not int or not 1<=profile[0]<=MAX:raise ValueError()
                _binding(profile[1])
            if self.profiles[0][1]==self.profiles[1][1] or type(self.maximum_records) is not int or not 1<=self.maximum_records<=4096 or not callable(self.authorize) or not callable(self.clock):raise ValueError()
            self._journal_binding();self._state(self.journal._current()[2])
        except Exception:
            raise AdmissionDenied('ANCHORED_PROVIDER_PAIR_ENROLLMENT_REQUIRED') from None

    def _journal_binding(self):
        if type(self.journal) is not AuthorizationJournal or self.journal.stream!=pair_stream(self.realm,self.profiles):raise ValueError()

    def _bind(self,pair,peer):
        self._journal_binding();_binding(peer)
        if type(pair) is not tuple or len(pair)!=2:raise ValueError()
        requests=[]
        for index,request in enumerate(pair):
            if type(request) is not Request or type(request.role) is not int or request.role!=index+1 or type(request.version) is not int:raise ValueError()
            for value in (request.fingerprint,request.workload,request.role_binding,request.channel,request.nonce):_binding(value)
            if (request.version,request.fingerprint)!=self.profiles[index] or type(request.started) is not int or not 0<=request.started<=MAX-15:raise ValueError()
            requests.append({'role':request.role,'version':request.version,'fingerprint':request.fingerprint.hex(),
                'workload':request.workload.hex(),'role_binding':request.role_binding.hex(),'channel':request.channel.hex(),
                'nonce':request.nonce.hex(),'started':request.started})
        if any(getattr(pair[0],field)!=getattr(pair[1],field) for field in ('workload','nonce','started')) or pair[0].role_binding==pair[1].role_binding or pair[0].channel==pair[1].channel:raise ValueError()
        return {'peer':peer.hex(),'requests':requests}

    def _decode(self,binding):
        if type(binding) is not dict or set(binding)!={'peer','requests'} or type(binding['requests']) is not list or len(binding['requests'])!=2:raise ValueError()
        peer=bytes.fromhex(hex_digest(binding['peer']));pair=[]
        for value in binding['requests']:
            if type(value) is not dict or set(value)!={'role','version','fingerprint','workload','role_binding','channel','nonce','started'}:raise ValueError()
            pair.append(Request(value['role'],value['version'],*(bytes.fromhex(hex_digest(value[name])) for name in ('fingerprint','workload','role_binding','channel','nonce')),value['started']))
        if self._bind(tuple(pair),peer)!=binding:raise ValueError()
        return binding

    @staticmethod
    def _id(binding):return digest({'peer':binding['peer'],'nonce':binding['requests'][0]['nonce']})

    def _now(self,binding,expires):
        started=binding['requests'][0]['started'];now=self.clock()
        if type(now) is not int or type(expires) is not int or not started<=now<expires<=started+15:raise ValueError()
        return now

    def _admit(self,phase,binding,expires):
        self._journal_binding();before=self._now(binding,expires)
        # Must verify enrolled peer/runtime and exact current two-role approval.
        # An asserted client-side verification flag is never sufficient proof.
        if self.authorize(phase,strict_json(canonical(binding)),expires) is not True:raise ValueError()
        self._journal_binding()
        if self._now(binding,expires)<before:raise ValueError()

    def _state(self,state):
        if len(state)>self.maximum_records:raise ValueError()
        for key,event in state.items():
            if type(event) is not dict or set(event)!={'request_id','request_digest','state','binding','expires','consumed_expiry'}:raise ValueError()
            binding=self._decode(event['binding']);started=binding['requests'][0]['started']
            if key!=self._id(binding) or event['request_id']!=key or event['request_digest']!=digest(binding) or type(event['expires']) is not int or not started<event['expires']<=started+15:raise ValueError()
            if event['state']=='provider-pair-issued-v1':
                if event['consumed_expiry'] is not None:raise ValueError()
            elif event['state']=='provider-pair-spent-v1':
                if type(event['consumed_expiry']) is not int or not started<event['consumed_expiry']<=event['expires']:raise ValueError()
            else:raise ValueError()
        return state

    def issue(self,pair,peer,expires):
        """Operator-only enrollment, never a runtime consume request route."""
        try:
            binding=self._bind(pair,peer);key=self._id(binding);self._admit('issue-pair',binding,expires)
            def make(state):
                state=self._state(state)
                if key in state or len(state)>=self.maximum_records:raise ValueError()
                self._admit('issue-pair',binding,expires)
                return {'request_id':key,'request_digest':digest(binding),'state':'provider-pair-issued-v1',
                        'binding':binding,'expires':expires,'consumed_expiry':None}
            event=self.journal._append(make);self._admit('issue-pair-confirm',binding,expires)
            if self._state(self.journal._current()[2]).get(key)!=event:raise ValueError()
            return True
        except Exception:
            raise AdmissionDenied('PROVIDER_PAIR_ISSUANCE_DENIED_OR_UNCERTAIN') from None

    def consume(self,pair,peer,expires):
        try:
            binding=self._bind(pair,peer);key=self._id(binding);self._admit('consume-pair',binding,expires)
            def make(state):
                event=self._state(state).get(key)
                if not event or event['state']!='provider-pair-issued-v1' or event['binding']!=binding or expires>event['expires']:raise ValueError()
                self._admit('consume-pair',binding,expires)
                return {**event,'state':'provider-pair-spent-v1','consumed_expiry':expires}
            event=self.journal._append(make);self._admit('consume-pair-confirm',binding,expires)
            if self._state(self.journal._current()[2]).get(key)!=event:raise ValueError()
            return True
        except Exception:
            raise AdmissionDenied('PROVIDER_PAIR_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    __call__=consume
