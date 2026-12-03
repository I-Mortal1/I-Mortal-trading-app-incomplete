"""Bind native-client channel challenges to the existing full Google SNP verifier.

Public-proof adaptation only: no quote issuer, TLS listener, signing key, secret
transport or accepting release authority. Use the actual connected TLS peer cert.
"""
from copy import deepcopy
from urllib.parse import urlsplit
from .common import CustodyDenied, canonical, digest, hex_digest
from .google_snp import GoogleSnpTokenVerifier
from .client_channel import AttestedChannelVerifier


class GoogleSnpChannelVerifier:
    def __init__(self,*,verifier,release_authority,origin,release_digest):
        try:
            if type(verifier) is not GoogleSnpTokenVerifier:raise ValueError()
            url=urlsplit(origin)
            if (url.scheme!='https' or not url.hostname or url.username or url.password
                    or url.path not in ('','/') or url.query or url.fragment):raise ValueError()
            if url.port is not None and not 1<=url.port<=65535:raise ValueError()
            if not callable(getattr(release_authority,'verify_current',None)):raise ValueError()
            self.verifier,self.release_authority=verifier,release_authority
            self.origin,self.release=origin,hex_digest(release_digest)
            self.clock=verifier.clock
            self._objects=self._identity_objects();self._methods=self._identity_methods()
            self._profile_pin=self._identity_profile()
        except Exception:raise CustodyDenied('PINNED_GOOGLE_SNP_CHANNEL_COMPOSITION_REQUIRED') from None

    def _identity_objects(self):
        v=self.verifier;e=v.workload.enrollment
        return (v,v.clock,v.current,v.hardware,v.workload,e,e.key,e.current,
                getattr(e.key,'key',None),self.release_authority,self.clock)

    def _identity_methods(self):
        v=self.verifier
        return (v.verify,v.hardware.verify,v.workload.verify,v.workload.enrollment.verify,
                self.release_authority.verify_current)

    def _identity_profile(self):
        v=self.verifier;e=v.workload.enrollment
        return (self.origin,self.release,v.policy,v.image,v.channel,v.hardware_policy_hash,
                digest(v.hardware.policy),v.hardware.path,v.hardware.sha,e.trust_model,e.channel_profile,
                tuple(getattr(e.key,k,None) for k in ('version','role','fingerprint')))

    def _profile(self):
        objects=self._identity_objects()
        if (len(objects)!=len(self._objects) or any(a is not b for a,b in zip(objects,self._objects))
                or self._identity_methods()!=self._methods or self._identity_profile()!=self._profile_pin):raise ValueError()
        v=self.verifier;p=v.hardware.policy
        if (digest(p)!=v.hardware_policy_hash or p.get('Digest')!=v.policy
                or p.get('WorkloadDigest')!=v.image or p.get('ChannelSPKIDigest')!=v.channel):raise ValueError()

    def request_binding(self,binding):
        """Exact public collector input; creates no proof or authorization."""
        try:
            self._profile()
            expected={'protocol','origin','policy_digest','workload_digest','release_digest','channel_spki_digest','nonce'}
            if (type(binding) is not dict or set(binding)!=expected or binding['protocol']!='imortal-attested-channel-v1'
                    or binding['origin']!=self.origin or binding['release_digest']!=self.release
                    or binding['policy_digest']!=self.verifier.policy or binding['workload_digest']!=self.verifier.image
                    or binding['channel_spki_digest']!=self.verifier.channel):raise ValueError()
            for key in expected-{'protocol','origin'}:hex_digest(binding[key])
            outer=deepcopy(binding)
            return dict(protocol='imortal-trading-attestation-v1',nonce=outer['nonce'],
                policy_digest=outer['policy_digest'],workload_digest=outer['workload_digest'],
                channel_spki_digest=outer['channel_spki_digest'],
                request_digest=digest(dict(protocol='imortal-snp-channel-request-v1',channel_binding=outer)))
        except Exception:raise CustodyDenied('EXACT_SNP_CHANNEL_REQUEST_REQUIRED') from None

    def _current(self,now,issued_at):
        self._profile()
        if type(now) is not int or type(issued_at) is not int or not 0<=now-issued_at<120:raise ValueError()
        if self.release_authority.verify_current(origin=self.origin,release_digest=self.release,
                policy_digest=self.verifier.policy,workload_digest=self.verifier.image,
                channel_spki_digest=self.verifier.channel,now=now) is not True:raise ValueError()
        self._profile()

    def verify(self,token,binding,*,now,issued_at):
        try:
            if type(token) is not dict or len(canonical(token))>4*1024*1024:raise ValueError()
            token,binding=deepcopy((token,binding))
            inner=self.request_binding(binding)
            self._current(now,issued_at)
            actual=self.clock()
            if type(actual) is not int or actual<now:raise ValueError()
            self._current(actual,issued_at)
            result=self.verifier.verify(token,inner,now=actual,issued_at=issued_at)
            finished=self.clock()
            if type(finished) is not int or finished<actual:raise ValueError()
            self._current(finished,issued_at)
            returned=self.clock()
            self._profile()
            if type(returned) is not int or returned<finished:raise ValueError()
            if (type(result) is not dict or result.get('platform')!='amd-sev-snp'
                    or result.get('binding_digest')!=digest(inner)
                    or type(result.get('expires_at')) is not int
                    or not returned<result['expires_at']<=issued_at+120):raise ValueError()
            return dict(platform='amd-sev-snp',binding_digest=digest(binding),expires_at=result['expires_at'])
        except Exception:raise CustodyDenied('CURRENT_ATTESTED_SNP_CHANNEL_REQUIRED') from None


def google_snp_client_channel(*,verifier,release_authority,origin,release_digest):
    adapter=GoogleSnpChannelVerifier(verifier=verifier,release_authority=release_authority,
                                    origin=origin,release_digest=release_digest)
    return AttestedChannelVerifier(attestation=adapter,clock=adapter.clock,origin=origin,
        policy_digest=verifier.policy,workload_digest=verifier.image,
        release_digest=release_digest,platform='amd-sev-snp')


def google_snp_signed_client_channel(*,verifier,release_authority,origin,release_digest):
    """Explicit signed-status composition; no callable/boolean authority fallback."""
    from .release_status import SignedChannelReleaseAuthority
    if type(release_authority) is not SignedChannelReleaseAuthority:
        raise CustodyDenied('SIGNED_RELEASE_STATUS_AUTHORITY_REQUIRED')
    release_authority._profile()
    return google_snp_client_channel(verifier=verifier,release_authority=release_authority,
                                    origin=origin,release_digest=release_digest)
