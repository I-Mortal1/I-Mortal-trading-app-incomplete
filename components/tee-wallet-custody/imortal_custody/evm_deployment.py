"""Protected registration adapter for the public-only V3 proof worker.

Providers must be enrolled in the attested composition. No accepting defaults,
network client, transaction submission, credentials or private-key handling.
"""
from copy import deepcopy
from types import MappingProxyType
from .common import CustodyDenied, canonical, digest, hex_digest
from .device_wallet_binding import address
from .registration_public import public_registration_evidence


class ProtectedV3DeploymentVerifier:
    def __init__(self, *, profile, configuration, proof_source, worker, finality):
        try:
            public_registration_evidence(profile);public_registration_evidence(configuration)
            p,c=deepcopy(profile),deepcopy(configuration)
            if set(p)!={'chain_id','network_set','factory_address','factory_code_hash','wallet_release_digest','recovery_policy_digest'}:raise ValueError()
            if set(c)!={'chain_id','network_set','genesis_hash','factory_address','developer_address','tee_signer_address','recovery_policy_digest','recovery_delay','recovery_window'}:raise ValueError()
            if type(p['chain_id']) is not int or not 0<p['chain_id']<=2**53-1 or p['network_set'] not in {'mainnet','testnet'}:raise ValueError()
            for k in ('chain_id','network_set','factory_address','recovery_policy_digest'):
                if p[k]!=c[k]:raise ValueError()
            for k in ('factory_code_hash','wallet_release_digest','recovery_policy_digest'):hex_digest(p[k])
            if hex_digest(c['genesis_hash'])=='0'*64 or c['recovery_policy_digest']=='0'*64:raise ValueError()
            for k in ('factory_address','developer_address','tee_signer_address'):address(c[k])
            for k in ('recovery_delay','recovery_window'):
                if type(c[k]) is not int or not 86400<=c[k]<=604800:raise ValueError()
            methods=(proof_source.collect_public_deployment_proof,worker.verify_deployment,
                     worker.is_current,finality.verify_finalized_header)
            if not all(callable(m) for m in methods):raise ValueError()
            self.profile,self.configuration=MappingProxyType(p),MappingProxyType(c)
            self.proof_source,self.worker,self.finality=proof_source,worker,finality
            self._objects=(proof_source,worker,finality)
            self._methods=methods
            self._identity=digest({'profile':p,'configuration':c})
        except Exception:raise CustodyDenied('PROTECTED_V3_DEPLOYMENT_COMPOSITION_REQUIRED') from None

    def _current(self, authorize):
        if (any(a is not b for a,b in zip((self.proof_source,self.worker,self.finality),self._objects))
            or (self.proof_source.collect_public_deployment_proof,self.worker.verify_deployment,
                self.worker.is_current,self.finality.verify_finalized_header)!=self._methods
            or digest({'profile':dict(self.profile),'configuration':dict(self.configuration)})!=self._identity):raise ValueError()
        # Root workflow callbacks normally return None or a timestamp. Only an
        # explicit false is a denial; exceptions always propagate as denials.
        if authorize() is False:raise ValueError()
        return True

    @staticmethod
    def _bundle(value):
        # Check bounds before deepcopy/JSON serialization. No accessors or custom
        # mappings; the proof source may only return public built-in JSON values.
        remaining=[524288];nodes=[0]
        def check(v,depth=0):
            nodes[0]+=1
            if depth>24 or nodes[0]>16384:raise ValueError()
            if type(v) is dict:
                if len(v)>128:raise ValueError()
                for k,child in v.items():
                    if type(k) is not str or not k.isascii() or len(k)>128:raise ValueError()
                    remaining[0]-=len(k)+4;check(child,depth+1)
            elif type(v) is list:
                if len(v)>256:raise ValueError()
                for child in v:check(child,depth+1)
            elif type(v) is str:
                if not v.isascii() or len(v)>remaining[0]:raise ValueError()
                remaining[0]-=len(v)+2
            elif v is None or type(v) is bool:remaining[0]-=16
            elif type(v) is int and 0<=v<=2**53-1:remaining[0]-=16
            else:raise ValueError()
            if remaining[0]<0:raise ValueError()
        check(value)
        if type(value) is not dict or set(value)!={'header_rlp','transaction','receipt','accounts'}:raise ValueError()
        h=value['header_rlp']
        if type(h) is not str or len(h)>8194 or not h.startswith('0x') or len(h)%2 or any(c not in '0123456789abcdef' for c in h[2:]):raise ValueError()
        if len(canonical(value))>524288:raise ValueError()
        return deepcopy(value)

    def verify_public_deployment(self, *, binding, profile, evidence, authorize):
        try:
            if not callable(authorize):raise ValueError()
            for v in (binding,profile,evidence):public_registration_evidence(v)
            binding,profile,evidence=deepcopy((binding,profile,evidence))
            if profile!=dict(self.profile) or binding.get('profile_digest')!=digest(profile):raise ValueError()
            if set(evidence)!={'wallet_address','transaction_hash','block_hash','block_number'}:raise ValueError()
            address(evidence['wallet_address']);hex_digest(evidence['transaction_hash']);hex_digest(evidence['block_hash'])
            if type(evidence['block_number']) is not int or not 0<evidence['block_number']<=2**53-1:raise ValueError()
            def current():return self._current(authorize)
            def runtime():
                current()
                if self.worker.is_current(authorize=current) is not True:raise ValueError()
                current()
            runtime()
            bundle=self._bundle(self.proof_source.collect_public_deployment_proof(
                binding=deepcopy(binding),profile=deepcopy(profile),evidence=deepcopy(evidence),authorize=current))
            current()
            anchor={'chain_id':self.configuration['chain_id'],'genesis_hash':self.configuration['genesis_hash'],
                    'header_rlp':bundle['header_rlp'],'block_hash':evidence['block_hash'],'block_number':evidence['block_number']}
            def finalized():
                current()
                if self.finality.verify_finalized_header(**deepcopy(anchor),authorize=current) is not True:raise ValueError()
                current()
            finalized();runtime()
            request={'protocol':'imortal-v3-deployment-worker-input-v1','configuration':dict(self.configuration),
                'binding':binding,'expectedProfile':profile,'evidence':evidence,'proofBundle':bundle,'approved_header':anchor}
            request_digest=digest(request)
            result=self.worker.verify_deployment(request=deepcopy(request),authorize=current)
            current();finalized();runtime()
            public_registration_evidence(result)
            expected={'protocol':'imortal-v3-deployment-worker-output-v1','request_digest':request_digest,
                'verified':True,'binding_digest':digest(binding),'wallet_address':evidence['wallet_address'],
                'block_hash':evidence['block_hash'],'block_number':evidence['block_number'],'can_transact':False}
            if type(result) is not dict or canonical(result)!=canonical(expected):raise ValueError()
            current();return True
        except Exception:raise CustodyDenied('PROTECTED_V3_DEPLOYMENT_DENIED') from None
