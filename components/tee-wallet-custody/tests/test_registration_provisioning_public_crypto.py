"""Exercise real public P-256 parsing and invalid signature denial."""
from dataclasses import asdict
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from imortal_custody import registration_provisioning_receipt as verifier
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.registration_provisioning_binding import RegistrationProvisioningBinding


_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d03010703420004'
_X = '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
_Y = '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'
_PRIME = int('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', 16)
_MEMBERSHIP = bytes.fromhex(_PREFIX + _X + _Y)
_HARDWARE = bytes.fromhex(_PREFIX + _X + f'{_PRIME - int(_Y, 16):064x}')
_INVALID_SIGNATURE = f'{1:064x}' * 2


class RegistrationProvisioningPublicCryptoTests(unittest.TestCase):
    expected = RegistrationProvisioningBinding(
        'windows', 'windows-tpm', '01' * 32, '02' * 32, '03' * 32, '04' * 32,
        '05' * 32, '06' * 32, '07' * 32, '08' * 32, 2, 100, 120,
    )

    def check(self):
        receipt = canonical({
            'protocol': 'imortal-registration-provisioning-receipt-v1',
            'audience': 'imortal-protected-registration-issuer',
            'binding': asdict(self.expected),
            'issued_at': 101,
            'expires_at': 115,
            'membership_signature': _INVALID_SIGNATURE,
            'hardware_signature': _INVALID_SIGNATURE,
        })
        return verifier.check_registration_provisioning_receipt(
            receipt, expected=self.expected, membership_spki=_MEMBERSHIP,
            hardware_spki=_HARDWARE, trusted_clock=lambda: 102,
        )

    def test_real_invalid_membership_signature_denies(self):
        actual_verify = verifier._verify
        rejected = []

        def observe(key, signature, message):
            try:
                actual_verify(key, signature, message)
            except InvalidSignature:
                rejected.append(message.split(b'\n', 1)[0])
                raise

        with patch.object(verifier, '_verify', side_effect=observe):
            with self.assertRaisesRegex(CustodyDenied, '^REGISTRATION_PROVISIONING_RECEIPT_DENIED$'):
                self.check()
        self.assertEqual(rejected, [b'I-MORTAL:REGISTRATION-PROVISIONING:MEMBERSHIP:V1'])

    def test_real_invalid_hardware_signature_denies_after_membership_double(self):
        actual_verify = verifier._verify
        rejected = []

        def observe(key, signature, message):
            domain = message.split(b'\n', 1)[0]
            if domain == b'I-MORTAL:REGISTRATION-PROVISIONING:MEMBERSHIP:V1':
                return
            try:
                actual_verify(key, signature, message)
            except InvalidSignature:
                rejected.append(domain)
                raise

        with patch.object(verifier, '_verify', side_effect=observe):
            with self.assertRaisesRegex(CustodyDenied, '^REGISTRATION_PROVISIONING_RECEIPT_DENIED$'):
                self.check()
        self.assertEqual(rejected, [b'I-MORTAL:REGISTRATION-PROVISIONING:HARDWARE:V1'])
