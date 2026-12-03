"""Public-key verification of a committed Security Umbrella operation receipt.

Receipt issuance must be implemented INSIDE the authoritative root deployment.
This module intentionally has no receipt-signing key, success flag, or issuer.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from types import MethodType,BuiltinMethodType
from .attestation import decode64
from .common import CustodyDenied,canonical,strict_json,snapshot_public_json

class RootReceiptVerifier:
    def __init__(self,public_key=None,*,is_current,signature_profile=None):
        from .I_Mortal_public_signature_profile import P256SignatureProfile
        if signature_profile is not None:
            if public_key is not None or type(signature_profile) is not P256SignatureProfile or signature_profile.role != "root-receipt":
                raise CustodyDenied("PINNED_ROOT_SIGNATURE_PROFILE_REQUIRED")
            self.key=signature_profile
        else:
            self.key=Ed25519PublicKey.from_public_bytes(public_key)
        self.is_current=is_current
        if not callable(is_current):raise CustodyDenied('ROOT_CURRENTNESS_REQUIRED')
        self._pins=(self.key,is_current,self.key.verify)

    def _configuration_current(self,pins):
        if type(pins)is not tuple or len(pins)!=3 or self._pins is not pins:
            raise CustodyDenied('ROOT_VERIFIER_CONTEXT_CHANGED')
        if self.key is not pins[0] or self.is_current is not pins[1]:
            raise CustodyDenied('ROOT_VERIFIER_CONTEXT_CHANGED')
        actual,original=self.key.verify,pins[2]
        if actual is original:return
        if type(actual)is MethodType and type(original)is MethodType and actual.__self__ is original.__self__ and actual.__func__ is original.__func__:return
        if type(actual)is BuiltinMethodType and type(original)is BuiltinMethodType and actual.__self__ is original.__self__ and actual.__name__==original.__name__:return
        raise CustodyDenied('ROOT_VERIFIER_CONTEXT_CHANGED')

    def verify(self,receipt,expected,*,now,issued_at):
        try:
            pins=self._pins
            self._configuration_current(pins)
            receipt,expected=snapshot_public_json([receipt,expected])
            if (type(expected) is not dict or type(now) is not int or type(issued_at) is not int
                    or not 0<=issued_at<=now<2**63):
                raise CustodyDenied('INVALID_ROOT_RECEIPT')
            if type(receipt) is not dict or set(receipt)!={'payload','signature'}:
                raise CustodyDenied('INVALID_ROOT_RECEIPT')
            p=receipt['payload']
            if type(p) is not dict or type(receipt['signature']) is not str or len(receipt['signature'])!=86 or len(canonical(p))>16384:
                raise CustodyDenied('INVALID_ROOT_RECEIPT')
            if set(p)!=set(expected)|{'committed_at','expires_at','grant_revision'} or any(p[k]!=v for k,v in expected.items()):
                raise CustodyDenied('ROOT_RECEIPT_SCOPE_MISMATCH')
            if any(type(p.get(k)) is not int for k in ('committed_at','expires_at','grant_revision')) or p['grant_revision']<=0 or not issued_at<=p['committed_at']<=now<p['expires_at']<=issued_at+120:
                raise CustodyDenied('ROOT_RECEIPT_EXPIRED')
            self.key.verify(decode64(receipt['signature']),canonical(p))
            self._configuration_current(pins)
            # A policy lookup may inspect, but cannot rewrite, signed scope.
            if self.is_current(snapshot_public_json(p),now) is not True:
                raise CustodyDenied('ROOT_AUTHORITY_NOT_CURRENT')
            self._configuration_current(pins)
            return p
        except CustodyDenied:
            raise
        except Exception:
            raise CustodyDenied('ROOT_RECEIPT_REJECTED') from None
