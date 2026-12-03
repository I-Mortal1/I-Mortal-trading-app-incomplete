"""Fail-closed relying party for an independently enrolled transaction inspector.

No scanner, issuer, private key, cloud deployment or permissive policy is included.
The inspector must decode/simulate the exact bytes and evaluate protected grants;
text classification alone is never an authorization decision.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from types import MethodType,BuiltinMethodType
from .attestation import decode64
from .common import CustodyDenied, canonical, digest, hex_digest,snapshot_inspection_json


class TransactionInspectionGate:
    def __init__(self, *, public_key=None, signature_profile=None, policy_digest, workload_digest, review, is_current):
        from .I_Mortal_public_signature_profile import P256SignatureProfile
        if signature_profile is not None:
            if public_key is not None or type(signature_profile) is not P256SignatureProfile or signature_profile.role!='transaction-inspection':
                raise CustodyDenied('PINNED_INSPECTION_SIGNATURE_PROFILE_REQUIRED')
            self.key=signature_profile
        else:
            self.key = Ed25519PublicKey.from_public_bytes(public_key)
        self.policy = hex_digest(policy_digest)
        self.workload = hex_digest(workload_digest)
        if not callable(review) or not callable(is_current):
            raise CustodyDenied('INSPECTION_DEPENDENCIES_REQUIRED')
        self.review = review
        self.is_current = is_current
        self._pins=(self.key,self.policy,self.workload,review,is_current,self.key.verify)

    def _configuration_current(self,pins):
        if type(pins) is not tuple or len(pins)!=6 or self._pins is not pins:raise ValueError()
        values=(self.key,self.policy,self.workload,self.review,self.is_current)
        if any(a is not b for a,b in zip(pins[:5],values)):raise ValueError()
        actual,original=self.key.verify,pins[5]
        if actual is original:return
        if (type(actual) is MethodType and type(original) is MethodType
                and actual.__self__ is original.__self__ and actual.__func__ is original.__func__):return
        if (type(actual) is BuiltinMethodType and type(original) is BuiltinMethodType
                and actual.__self__ is original.__self__ and actual.__name__==original.__name__):return
        raise ValueError()

    def acquire(self, request, binding, message, authority, *, now):
        try:
            pins=self._pins
            TransactionInspectionGate._configuration_current(self, pins)
            if type(now) is not int or now<0:raise ValueError()
            if type(message) is not bytes or len(message) != 32:
                raise ValueError()
            request,binding,authority=(snapshot_inspection_json(v) for v in (request,binding,authority))
            expected = {
                'protocol': 'imortal-transaction-inspection-v2',
                'custody_binding_digest': digest(binding),
                'request_digest': digest(request),
                'signing_digest': message.hex(),
                'root_authority_digest': digest(authority),
                'inspection_policy_digest': self.policy,
                'inspector_workload_digest': self.workload,
            }
            # Transport is an independently measured deployment dependency. It
            # receives transaction/public authorization data, never wallet keys.
            receipt = self.review(snapshot_inspection_json({'expected': expected, 'request': request,
                                          'binding': binding, 'authority': authority}))
            TransactionInspectionGate._configuration_current(self, pins)
            receipt = snapshot_inspection_json(receipt)
            TransactionInspectionGate.revalidate(self, receipt, expected, now=now)
            TransactionInspectionGate._configuration_current(self, pins)
            return canonical({'receipt': receipt, 'expected': expected})
        except Exception:
            raise CustodyDenied('TRANSACTION_INSPECTION_REQUIRED') from None

    def revalidate(self, receipt, expected=None, *, now):
        try:
            pins=self._pins
            TransactionInspectionGate._configuration_current(self, pins)
            if expected is None:
                from .common import strict_json
                if type(receipt) is not bytes or not 0<len(receipt)<=32768:raise ValueError()
                lease = strict_json(receipt.decode('ascii'))
                if type(lease) is not dict or set(lease)!={'receipt','expected'}:raise ValueError()
                receipt, expected = lease['receipt'], lease['expected']
            receipt,expected=snapshot_inspection_json(receipt),snapshot_inspection_json(expected)
            # A lease is untrusted input: its expected fields cannot select a
            # different inspector policy/workload or signature domain. Enforce
            # our configured scope even for direct serialized-lease revalidation.
            if (type(expected) is not dict or set(expected)!={
                    'protocol','custody_binding_digest','request_digest','signing_digest',
                    'root_authority_digest','inspection_policy_digest','inspector_workload_digest'}
                    or type(expected['protocol']) is not str
                    or expected['protocol']!='imortal-transaction-inspection-v2'
                    or type(self.policy) is not str or type(self.workload) is not str
                    or expected['inspection_policy_digest']!=self.policy
                    or expected['inspector_workload_digest']!=self.workload): raise ValueError()
            for name,value in expected.items():
                if name!='protocol':
                    if type(value) is not str: raise ValueError()
                    hex_digest(value)
            if (type(now) is not int or type(receipt) is not dict
                    or set(receipt) != {'payload', 'signature'}
                    or type(receipt['signature']) is not str):
                raise ValueError()
            p = snapshot_inspection_json(receipt['payload'])
            if len(canonical(p)) > 16384 or len(receipt['signature']) != 86:
                raise ValueError()
            checks = {'provenance', 'prompt_injection', 'tampering', 'decoded_policy', 'simulation'}
            if type(p) is not dict or set(p) != set(expected) | {'issued_at', 'expires_at', 'checks','context_digest','evaluation_digest'}:
                raise ValueError()
            hex_digest(p['context_digest']);hex_digest(p['evaluation_digest'])
            if any(p[k] != v for k, v in expected.items()):
                raise ValueError()
            if p['checks'] != {k: 'pass' for k in checks}:
                raise ValueError()
            if any(type(p[k]) is not int for k in ('issued_at', 'expires_at')):
                raise ValueError()
            if not 0 <= p['issued_at'] <= now < p['expires_at'] <= p['issued_at'] + 30:
                raise ValueError()
            self.key.verify(decode64(receipt['signature']), canonical(p))
            TransactionInspectionGate._configuration_current(self, pins)
            if self.is_current(snapshot_inspection_json(p), now) is not True:
                raise ValueError()
            TransactionInspectionGate._configuration_current(self, pins)
            return True
        except Exception:
            raise CustodyDenied('TRANSACTION_INSPECTION_REJECTED') from None
