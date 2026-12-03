"""Azure MAA SEV-SNP JWT verification; native vTPM/workload proof is mandatory.

MAA boot/HCL measurement and a passthrough nonce alone do NOT attest the app or
prove freshness of its hardware evidence. No default native proof success exists.
"""
import re
from copy import deepcopy
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from .attestation import decode64
from .common import CustodyDenied,digest,hex_digest,strict_json

SVNS=('bootloader','microcode','snpfw','tee','guest')
class AzureSnpTokenVerifier:
    def __init__(self,policy,*,current_trust,verify_guest_evidence=None):
        self.policy=deepcopy(policy);self.current_trust=current_trust;self.guest=verify_guest_evidence
        if policy.get('provider')!='azure-maa-sevsnpvm' or policy.get('algorithm')!='RS256' or not re.fullmatch(r'https://[a-z0-9-]+\.[a-z0-9-]+\.attest\.azure\.net',policy.get('issuer','')):
            raise CustodyDenied('AZURE_SNP_PROFILE_NOT_CONFIGURED')
        hex_digest(policy.get('policy_digest'))
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}',policy.get('maa_policy_hash','')) or not re.fullmatch('[0-9a-f]{96}',policy.get('launch_measurement','')):
            raise CustodyDenied('APPROVED_SNP_POLICY_REQUIRED')
        if set(policy.get('minimum_svns',{}))!=set(SVNS) or any(type(v)is not int or v<1 for v in policy['minimum_svns'].values()) or not policy.get('keys') or not callable(current_trust):
            raise CustodyDenied('SNP_TRUST_AND_PATCH_POLICY_REQUIRED')

    def verify(self,token,binding,*,now,issued_at):
        try:return self._verify(token,binding,now=now,issued_at=issued_at)
        except CustodyDenied:raise
        except Exception:raise CustodyDenied('AZURE_SNP_ATTESTATION_REJECTED') from None

    def _verify(self,token,binding,*,now,issued_at):
        p=self.policy
        if self.guest is None or type(now)is not int or type(issued_at)is not int or not 0<=now-issued_at<120:
            raise CustodyDenied('NATIVE_SNP_GUEST_PROOF_REQUIRED')
        if not isinstance(token,str) or len(token)>131072 or len(token.split('.'))!=3:
            raise CustodyDenied('INVALID_ATTESTATION_TOKEN')
        h,c,s=token.split('.');header,claims=strict_json(decode64(h)),strict_json(decode64(c))
        if not isinstance(header,dict) or not isinstance(claims,dict) or header.get('alg')!='RS256' or header.get('typ')!='JWT' or set(header)-{'alg','typ','kid','jku','x5c','x5t'}:
            raise CustodyDenied('INVALID_ATTESTATION_HEADER')
        kid=header.get('kid')
        if not isinstance(kid,str) or kid not in p['keys'] or self.current_trust(p['policy_digest'],kid,now) is not True:
            raise CustodyDenied('SNP_TRUST_NOT_CURRENT')
        trusted=p['keys'][kid]
        if not trusted['not_before']<=now<trusted['expires_at']:
            raise CustodyDenied('SNP_TRUST_EXPIRED')
        key=serialization.load_pem_public_key(trusted['public_key_pem'].encode())
        if not isinstance(key,rsa.RSAPublicKey) or key.key_size<2048:
            raise CustodyDenied('INVALID_ATTESTATION_KEY')
        key.verify(decode64(s),(h+'.'+c).encode(),padding.PKCS1v15(),hashes.SHA256())
        if any(type(claims.get(k))is not int for k in ('iat','nbf','exp')) or not issued_at<=claims['iat']<=claims['nbf']<=now<claims['exp'] or claims['exp']-claims['iat']>300:
            raise CustodyDenied('SNP_TOKEN_EXPIRED')
        if claims.get('iss')!=p['issuer'] or claims.get('x-ms-ver')!='1.0' or claims.get('x-ms-attestation-type')!='sevsnpvm' or claims.get('x-ms-policy-hash')!=p['maa_policy_hash']:
            raise CustodyDenied('SNP_POLICY_MISMATCH')
        if claims.get('x-ms-sevsnpvm-is-debuggable') is not False or claims.get('x-ms-sevsnpvm-migration-allowed') is not False or type(claims.get('x-ms-sevsnpvm-vmpl'))is not int or claims['x-ms-sevsnpvm-vmpl']!=0:
            raise CustodyDenied('UNSAFE_SNP_STATE')
        if claims.get('x-ms-sevsnpvm-launchmeasurement')!=p['launch_measurement']:
            raise CustodyDenied('SNP_MEASUREMENT_MISMATCH')
        for name,minimum in p['minimum_svns'].items():
            actual=claims.get('x-ms-sevsnpvm-'+name+'-svn')
            if type(actual)is not int or actual<minimum:
                raise CustodyDenied('SNP_TCB_TOO_OLD')
        if binding.get('policy_digest')!=p['policy_digest'] or not re.fullmatch('[0-9a-f]{64}',binding.get('nonce','')):
            raise CustodyDenied('SNP_BINDING_MISMATCH')
        # Independently acquired native quote/PCR proof must bind BOTH current
        # challenge and approved immutable app. Never accept claims['nonce'] alone.
        if self.guest(deepcopy(claims),deepcopy(binding),issued_at,now) is not True or self.current_trust(p['policy_digest'],kid,now) is not True:
            raise CustodyDenied('NATIVE_SNP_GUEST_PROOF_REJECTED')
        return {'platform':'amd-sev-snp','token_digest':digest(token),'binding_digest':digest(binding),'expires_at':min(claims['exp'],issued_at+120)}
