"""Software protocol checks; no actual scanner, enclave or enrollment approval."""
import base64
import copy
import json
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.transaction_inspection import TransactionInspectionGate


class InspectionTests(unittest.TestCase):
    def test_active_input_and_bytes_subclasses_are_rejected_before_hooks(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append('copy');return {}
        class PoisonBytes(bytes):
            def hex(self):touched.append('hex');return 'a'*64
            def decode(self,*args):touched.append('decode');return '{}'
        with self.assertRaises(CustodyDenied):self.gate.acquire(Poison(),{},b'd'*32,{},now=1000)
        with self.assertRaises(CustodyDenied):self.gate.acquire({}, {},PoisonBytes(b'd'*32),{},now=1000)
        with self.assertRaises(CustodyDenied):self.gate.revalidate(PoisonBytes(b'{}'),now=1000)
        self.assertEqual(touched,[])

    def test_lease_wire_rejects_extra_fields_and_oversized_input(self):
        lease=self.acquire()
        value=json.loads(lease);value['unknown']='forbidden'
        with self.assertRaises(CustodyDenied):self.gate.revalidate(canonical(value),now=1000)
        with self.assertRaises(CustodyDenied):self.gate.revalidate(b' '*32769,now=1000)
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.change = lambda p: None
        self.current = True
        self.envelope = None
        def review(envelope):
            self.envelope = copy.deepcopy(envelope)
            p = {**envelope['expected'], 'issued_at': 1000, 'expires_at': 1030,
                 'checks': {k: 'pass' for k in ('provenance', 'prompt_injection', 'tampering', 'decoded_policy', 'simulation')},
                 'context_digest':'e'*64,'evaluation_digest':'f'*64}
            self.change(p)
            return {'payload': p, 'signature': base64.urlsafe_b64encode(self.key.sign(canonical(p))).decode().rstrip('=')}
        self.gate = TransactionInspectionGate(
            public_key=self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
            policy_digest='a'*64, workload_digest='b'*64, review=review,
            is_current=lambda *_: self.current)

    def acquire(self):
        return self.gate.acquire({'permit': {'data': '0x1234'}}, {'nonce': 'c'*64}, b'd'*32,
                                 {'grant_revision': 1}, now=1000)

    def test_valid_receipt_rechecks_expiry_and_current_enrollment(self):
        lease = self.acquire()
        self.assertTrue(self.gate.revalidate(lease, now=1029))
        with self.assertRaises(CustodyDenied): self.gate.revalidate(lease, now=1030)
        self.current = False
        with self.assertRaises(CustodyDenied): self.gate.revalidate(lease, now=1001)

    def test_every_scope_field_is_signed_and_exact(self):
        self.acquire()
        for field in self.envelope['expected']:
            self.change = lambda p, f=field: p.__setitem__(f, 'wrong')
            with self.subTest(field=field), self.assertRaises(CustodyDenied): self.acquire()

    def test_failed_unknown_missing_and_extra_checks_deny(self):
        for value in ('block', 'unknown', 'timeout', 'skipped', True):
            self.change = lambda p, v=value: p['checks'].__setitem__('prompt_injection', v)
            with self.subTest(value=value), self.assertRaises(CustodyDenied): self.acquire()
        self.change = lambda p: p['checks'].pop('simulation')
        with self.assertRaises(CustodyDenied): self.acquire()
        self.change = lambda p: p['checks'].__setitem__('unrecognized', 'pass')
        with self.assertRaises(CustodyDenied): self.acquire()

    def test_future_expired_long_and_boolean_times_deny(self):
        for field, value in [('issued_at', 1001), ('expires_at', 1000), ('expires_at', 1031), ('issued_at', True)]:
            self.change = lambda p, f=field, v=value: p.__setitem__(f, v)
            with self.subTest(field=field, value=value), self.assertRaises(CustodyDenied): self.acquire()

    def test_receipt_cannot_be_reused_for_different_transaction_or_nonce(self):
        lease = self.acquire()
        import json
        receipt = json.loads(lease)['receipt']
        self.gate.review = lambda _: receipt
        for request, binding, message, authority in [
            ({'permit': {'data': '0x5678'}}, {'nonce': 'c'*64}, b'd'*32, {'grant_revision': 1}),
            ({'permit': {'data': '0x1234'}}, {'nonce': 'e'*64}, b'd'*32, {'grant_revision': 1}),
            ({'permit': {'data': '0x1234'}}, {'nonce': 'c'*64}, b'e'*32, {'grant_revision': 1}),
            ({'permit': {'data': '0x1234'}}, {'nonce': 'c'*64}, b'd'*32, {'grant_revision': 2}),
        ]:
            with self.assertRaises(CustodyDenied):
                self.gate.acquire(request, binding, message, authority, now=1000)

    def test_untrusted_key_and_transport_failure_are_redacted(self):
        original = self.gate.review
        self.key = Ed25519PrivateKey.generate()
        with self.assertRaises(CustodyDenied): self.acquire()
        self.gate.review = lambda _: (_ for _ in ()).throw(RuntimeError('PRIVATE PROVIDER DETAIL'))
        with self.assertRaisesRegex(CustodyDenied, '^TRANSACTION_INSPECTION_REQUIRED$'): self.acquire()


if __name__ == '__main__':
    unittest.main()
