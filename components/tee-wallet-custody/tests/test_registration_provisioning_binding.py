"""Public metadata cases for the registration provisioning binding."""
import unittest
from dataclasses import asdict, replace

from imortal_custody.common import CustodyDenied
from imortal_custody.registration_provisioning_binding import (
    RegistrationProvisioningBinding,
    bind_registration_provisioning_receipt,
)


class RegistrationProvisioningBindingTests(unittest.TestCase):
    expected = RegistrationProvisioningBinding(
        'windows', 'windows-tpm', '01' * 32, '02' * 32, '03' * 32, '04' * 32,
        '05' * 32, '06' * 32, '07' * 32, '08' * 32, 2, 100, 120,
    )

    def check(self, value, *, expected=None, now=100):
        return bind_registration_provisioning_receipt(
            value, expected=self.expected if expected is None else expected, now=now,
        )

    def test_approved_platform_profiles(self):
        profiles = (
            ('windows', 'windows-tpm'), ('linux', 'linux-tpm'),
            ('android', 'android-strongbox'), ('ios', 'ios-secure-enclave'),
            ('macos', 'macos-secure-enclave'),
        )
        fingerprints = set()
        for platform, profile in profiles:
            expectation = replace(self.expected, platform=platform, hardware_profile=profile)
            fingerprints.add(self.check(asdict(expectation), expected=expectation))
        self.assertEqual(len(fingerprints), len(profiles))

    def test_changed_reference_or_epoch_denies(self):
        for field in (
            'account_ref', 'registration_ref', 'device_ref', 'encryption_key_ref',
            'authentication_key_ref', 'hardware_evidence_ref', 'challenge_ref', 'device_event_ref',
        ):
            with self.subTest(field=field), self.assertRaises(CustodyDenied):
                self.check({**asdict(self.expected), field: 'aa' * 32})
        with self.assertRaises(CustodyDenied):
            self.check({**asdict(self.expected), 'device_authorization_epoch': 1})

    def test_key_alias_and_software_profile_deny_even_if_expected(self):
        for expectation in (
            replace(self.expected, encryption_key_ref=self.expected.authentication_key_ref),
            replace(self.expected, hardware_profile='software'),
        ):
            with self.assertRaises(CustodyDenied):
                self.check(asdict(expectation), expected=expectation)

    def test_time_and_unknown_fields_fail_closed(self):
        for now in (99, 120, True):
            with self.assertRaises(CustodyDenied):
                self.check(asdict(self.expected), now=now)
        with self.assertRaises(CustodyDenied):
            self.check({**asdict(self.expected), 'extra': True})
