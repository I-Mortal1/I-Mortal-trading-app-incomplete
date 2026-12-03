"""Public attestation/channel binding verification for a trusted native client.

Invoke on the actual TLS peer before transmitting private data on THAT connection.
This verifier is not installed in the browser and does not attest browser delivery.
No generic cloud certificate or MAA boot token alone can satisfy this boundary.
"""
from copy import deepcopy
import hashlib
import secrets
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from .common import CustodyDenied,digest,hex_digest

class AttestedChannelVerifier:
    def __init__(self,*,attestation,clock,origin,policy_digest,workload_digest,release_digest,platform):
        from urllib.parse import urlsplit
        u=urlsplit(origin)
        if u.scheme!='https' or not u.hostname or u.username or u.password or u.path not in ('','/') or u.query or u.fragment:raise CustodyDenied('FIXED_ATTESTED_ORIGIN_REQUIRED')
        if platform not in ('amd-sev-snp','intel-tdx'):raise CustodyDenied('UNSUPPORTED_CHANNEL_PLATFORM')
        self.vendor=attestation;self.clock=clock;self.origin=origin;self.policy=hex_digest(policy_digest)
        self.workload=hex_digest(workload_digest);self.release=hex_digest(release_digest);self.platform=platform
        self.pending={}
    def challenge(self,peer_certificate_der):
        try:
            # TLS chain/hostname verification must already have succeeded in the
            # trusted connection implementation. Bind the protected private key's
            # public SPKI, not a certificate name or a caller approval boolean.
            cert=x509.load_der_x509_certificate(peer_certificate_der)
            spki=cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
            now=self.clock()
            if type(now)is not int:raise ValueError()
            self.pending={n:v for n,v in self.pending.items() if now-v[1]<120}
            if len(self.pending)>=32:raise ValueError()
            binding={'protocol':'imortal-attested-channel-v1','origin':self.origin,'policy_digest':self.policy,'workload_digest':self.workload,'release_digest':self.release,'channel_spki_digest':hashlib.sha256(spki).hexdigest(),'nonce':secrets.token_hex(32)}
            self.pending[binding['nonce']]=(digest(binding),now)
            return binding
        except Exception:raise CustodyDenied('ATTESTED_CHANNEL_CHALLENGE_DENIED') from None
    def verify(self,binding,token,peer_certificate_der):
        try:
            binding=deepcopy(binding)
            known=self.pending.pop(binding['nonce'],None);now=self.clock()
            if known is None or digest(binding)!=known[0] or type(now)is not int or not 0<=now-known[1]<120:raise ValueError()
            cert=x509.load_der_x509_certificate(peer_certificate_der)
            spki=cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
            if hashlib.sha256(spki).hexdigest()!=binding['channel_spki_digest']:raise ValueError()
            verified=self.vendor.verify(token,deepcopy(binding),now=now,issued_at=known[1])
            finished=self.clock()
            if (type(finished) is not int or finished<now or not 0<=finished-known[1]<120
                    or verified['platform']!=self.platform or verified['binding_digest']!=digest(binding)
                    or type(verified['expires_at'])is not int or not finished<verified['expires_at']<=known[1]+120):raise ValueError()
            return {'channel_spki_digest':binding['channel_spki_digest'],'binding_digest':digest(binding),'expires_at':verified['expires_at']}
        except Exception:raise CustodyDenied('ATTESTED_CHANNEL_REQUIRED') from None
