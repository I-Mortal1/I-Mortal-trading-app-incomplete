"""Relying-party verifier for Intel Trust Authority's signed TDX JWT profile.

Vendor quote/collateral checking is delegated to Intel's attestation service.
Public signing keys, measurements and policy IDs must be independently provisioned.
No JKU/JWK/X5C in an incoming token is ever used as a trust anchor.
"""
import base64
import re
from copy import deepcopy
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from .common import CustodyDenied, digest, hex_digest, strict_json

def decode64(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise CustodyDenied('INVALID_TOKEN_ENCODING')
    try:
        raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
        if base64.urlsafe_b64encode(raw).decode().rstrip('=') != value:
            raise ValueError()
        return raw
    except ValueError:
        raise CustodyDenied('INVALID_TOKEN_ENCODING') from None

class IntelTdxTokenVerifier:
    def __init__(self, policy, *, current_trust):
        # current_trust checks authoritative policy/key revocation outside VM rollback state.
        self.policy = deepcopy(policy)
        self.current_trust = current_trust
        if policy.get('provider') != 'intel-trust-authority-tdx' or policy.get('algorithm') != 'PS384':
            raise CustodyDenied('ATTESTATION_PROFILE_NOT_CONFIGURED')
        self.policy_id = hex_digest(policy.get('policy_digest'))
        expected = {'tdx_mrtd', 'tdx_rtmr0', 'tdx_rtmr1', 'tdx_rtmr2', 'tdx_rtmr3'}
        if set(policy.get('measurements', {})) != expected or any(not isinstance(v,str) or not re.fullmatch('[0-9a-f]{96}',v) for v in policy['measurements'].values()):
            raise CustodyDenied('APPROVED_MEASUREMENTS_REQUIRED')
        if not isinstance(policy.get('matched_policy_ids'), list) or not policy['matched_policy_ids'] or not all(isinstance(x,str) and x for x in policy['matched_policy_ids']):
            raise CustodyDenied('APPROVED_APPRAISAL_POLICY_REQUIRED')
        if policy.get('issuer') not in ('https://portal.trustauthority.intel.com','https://portal.eu.trustauthority.intel.com'):
            raise CustodyDenied('UNSUPPORTED_ATTESTATION_ISSUER')
        if not callable(current_trust) or not policy.get('keys'):
            raise CustodyDenied('ATTESTATION_TRUST_REQUIRED')

    def verify(self, token, binding, *, now, issued_at):
        try:
            return self._verify(token,binding,now=now,issued_at=issued_at)
        except CustodyDenied:
            raise
        except Exception:
            raise CustodyDenied('ATTESTATION_REJECTED') from None

    def _verify(self, token, binding, *, now, issued_at):
        p = self.policy
        if type(now) is not int or type(issued_at) is not int or not 0 <= now-issued_at <= 120:
            raise CustodyDenied('CHALLENGE_EXPIRED')
        if not isinstance(token,str) or len(token)>131072 or len(token.split('.'))!=3:
            raise CustodyDenied('INVALID_ATTESTATION_TOKEN')
        h,c,s = token.split('.')
        header,claims = strict_json(decode64(h)),strict_json(decode64(c))
        if not isinstance(header,dict) or not isinstance(claims,dict) or header.get('alg')!='PS384' or header.get('typ')!='JWT' or set(header)-{'alg','typ','kid','jku'}:
            raise CustodyDenied('INVALID_ATTESTATION_HEADER')
        kid=header.get('kid')
        if not isinstance(kid,str) or kid not in p['keys']:
            raise CustodyDenied('UNTRUSTED_ATTESTATION_KEY')
        if self.current_trust(self.policy_id,kid,now) is not True:
            raise CustodyDenied('ATTESTATION_TRUST_NOT_CURRENT')
        key_record=p['keys'][kid]
        if not key_record['not_before']<=now<key_record['expires_at']:
            raise CustodyDenied('ATTESTATION_KEY_EXPIRED')
        key=serialization.load_pem_public_key(key_record['public_key_pem'].encode())
        if not isinstance(key,rsa.RSAPublicKey) or key.key_size<3072:
            raise CustodyDenied('INVALID_ATTESTATION_KEY')
        try:
            key.verify(decode64(s),(h+'.'+c).encode('ascii'),padding.PSS(mgf=padding.MGF1(hashes.SHA384()),salt_length=48),hashes.SHA384())
        except InvalidSignature:
            raise CustodyDenied('ATTESTATION_SIGNATURE_INVALID') from None
        if any(type(claims.get(k)) is not int for k in ('iat','exp','nbf')) or claims.get('iss')!=p['issuer'] or claims.get('ver')!='2.0.0':
            raise CustodyDenied('INVALID_ATTESTATION_CLAIMS')
        if not issued_at<=claims['iat']<=now or not claims['iat']<=claims['nbf']<=now<claims['exp'] or claims['exp']-claims['iat']>300:
            raise CustodyDenied('ATTESTATION_EXPIRED')
        matched=claims.get('policy_ids_matched',[])
        if not isinstance(matched,list) or not set(p['matched_policy_ids']).issubset(matched) or claims.get('policy_ids_unmatched',[])!=[]:
            raise CustodyDenied('APPRAISAL_POLICY_REJECTED')
        # Deliberately support the documented composite `tdx` claim shape only.
        t=claims.get('tdx')
        if not isinstance(t,dict) or t.get('attester_type')!='TDX' or t.get('dbgstat')!='disabled' or t.get('tdx_is_debuggable') is not False or t.get('tdx_is_migratable') is not False or t.get('tdx_td_attributes_debug') is not False or t.get('tdx_td_attributes_migratable') is not False or t.get('attester_tcb_status')!='UpToDate':
            raise CustodyDenied('UNSAFE_TEE_STATE')
        if t.get('attester_advisory_ids')!=[]:
            raise CustodyDenied('TEE_ADVISORIES_PRESENT')
        if any(t.get(k)!=v for k,v in p['measurements'].items()):
            raise CustodyDenied('WORKLOAD_MEASUREMENT_MISMATCH')
        # Workload-provided data endorsed by the vendor report; never trust an
        # unendorsed custom JWT claim as a substitute for runtime-data binding.
        if t.get('attester_runtime_data')!={'imortal':binding}:
            raise CustodyDenied('ATTESTATION_BINDING_MISMATCH')
        if binding.get('policy_digest')!=self.policy_id or not re.fullmatch('[0-9a-f]{64}',binding.get('nonce','')):
            raise CustodyDenied('INVALID_ATTESTATION_BINDING')
        if self.current_trust(self.policy_id,kid,now) is not True:
            raise CustodyDenied('ATTESTATION_TRUST_NOT_CURRENT')
        return {'token_digest':digest(token),'binding_digest':digest(binding),'expires_at':min(claims['exp'],issued_at+120),'platform':'intel-tdx'}
