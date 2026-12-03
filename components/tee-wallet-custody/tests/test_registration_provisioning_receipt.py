"""Public data and verification doubles for provisioning receipt composition."""
from dataclasses import asdict
from hashlib import sha256
import unittest
from unittest.mock import patch

from imortal_custody import registration_provisioning_receipt as verifier
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.registration_provisioning_binding import RegistrationProvisioningBinding


class RegistrationProvisioningReceiptTests(unittest.TestCase):
    expected = RegistrationProvisioningBinding(
        'windows', 'windows-tpm', '01' * 32, '02' * 32, '03' * 32, '04' * 32,
        '05' * 32, '06' * 32, '07' * 32, '08' * 32, 2, 100, 120,
    )
    membership_pin = bytes([1]) * 91
    hardware_pin = bytes([2]) * 91

    def setUp(self):
        self.statement = {
            'protocol': 'imortal-registration-provisioning-receipt-v1',
            'audience': 'imortal-protected-registration-issuer',
            'binding': asdict(self.expected),
            'issued_at': 101,
            'expires_at': 115,
        }
        self.receipt = dict(self.statement, membership_signature='membership', hardware_signature='hardware')
        for name, result in (('_public', lambda value: value), ('_signature', lambda value: value), ('_verify', None)):
            mock = self.enterContext(patch.object(verifier, name, side_effect=result))
            setattr(self, name, mock)

    def check(self, *, wire=None, times=(102, 103), hardware_pin=None):
        clock = iter(times)
        return verifier.check_registration_provisioning_receipt(
            canonical(self.receipt) if wire is None else wire,
            expected=self.expected, membership_spki=self.membership_pin,
            hardware_spki=self.hardware_pin if hardware_pin is None else hardware_pin,
            trusted_clock=lambda: next(clock),
        )

    def test_both_authorities_check_exact_statement_in_distinct_domains(self):
        result = self.check()
        statement = canonical(self.statement)
        calls = [entry.args for entry in self._verify.call_args_list]
        self.assertEqual(calls, [
            (self.membership_pin, 'membership', b'I-MORTAL:REGISTRATION-PROVISIONING:MEMBERSHIP:V1\n' + statement),
            (self.hardware_pin, 'hardware', b'I-MORTAL:REGISTRATION-PROVISIONING:HARDWARE:V1\n' + statement),
        ])
        self.assertEqual(result.receipt_sha256, sha256(canonical(self.receipt)).hexdigest())
        self.assertEqual(result.expires_at, 115)

    def test_shared_authority_and_wrong_binding_deny_before_public_key_load(self):
        with self.assertRaisesRegex(CustodyDenied, '^REGISTRATION_PROVISIONING_RECEIPT_DENIED$'):
            self.check(hardware_pin=self.membership_pin)
        self.receipt['binding']['device_authorization_epoch'] = 3
        with self.assertRaisesRegex(CustodyDenied, '^REGISTRATION_PROVISIONING_RECEIPT_DENIED$'):
            self.check()
        self._public.assert_not_called()
        self._verify.assert_not_called()

    def test_missing_signature_and_noncanonical_wire_deny_before_verification(self):
        with self.assertRaises(CustodyDenied):
            self.check(wire=b' ' + canonical(self.receipt))
        self.receipt.pop('hardware_signature')
        with self.assertRaises(CustodyDenied):
            self.check()
        self._verify.assert_not_called()

    def test_either_signature_failure_denies(self):
        for failure_index in (0, 1):
            self._verify.reset_mock()
            self._verify.side_effect = [None] * failure_index + [ValueError('denied')]
            with self.subTest(failure_index=failure_index), self.assertRaises(CustodyDenied):
                self.check()
            self.assertEqual(self._verify.call_count, failure_index + 1)

    def test_time_must_stay_current_through_both_verifications(self):
        for times in ((102, 101), (102, 115), (102, True)):
            with self.subTest(times=times), self.assertRaises(CustodyDenied):
                self.check(times=times)
        self.assertEqual(self._verify.call_count, 6)
