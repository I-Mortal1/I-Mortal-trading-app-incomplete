"""Reference-only boundary regression checks. RAM fixtures, no real custody."""
import hashlib
import unittest
from cryptography.hazmat.primitives.asymmetric import ec
from imortal_custody.common import CustodyDenied
from guarded_hsm import ExecutionHsmSigner
import test_guarded_hsm as fixtures


class PublicSigningReferenceTests(unittest.TestCase):
    def test_substituted_reference_denied_before_claim_or_provider(self):
        for field, value in (('key_fingerprint', '4'*64),
                             ('key_version', fixtures.VERSION+'0'),
                             ('account_ref', '5'*64)):
            fixture = fixtures.GuardedHsmTests(); fixture.setUp()
            fixture.auth[field] = value
            with self.subTest(field=field):
                with self.assertRaises(CustodyDenied): fixture.sign()
                self.assertEqual(fixture.claims, 0)
                self.assertEqual(fixture.calls, [])

    def test_valid_public_reference_is_not_authorization(self):
        fixture = fixtures.GuardedHsmTests(); fixture.setUp()
        self.assertEqual(fixture.signer.fingerprint,
                         hashlib.sha256(fixture.der).hexdigest())
        fixture.allowed = False
        with self.assertRaises(CustodyDenied): fixture.sign()
        self.assertEqual(fixture.claims, 0)
        self.assertEqual(fixture.calls, [])

    def test_constructor_has_no_private_material_input(self):
        for field in ('private_key', 'private_key_der', 'mnemonic', 'seed'):
            fixture = fixtures.GuardedHsmTests(); fixture.setUp()
            config = dict(fixture.config, **{field: 'FORBIDDEN_FIXTURE_INPUT'})
            with self.subTest(field=field):
                with self.assertRaises(TypeError): ExecutionHsmSigner(**config)
                self.assertEqual(fixture.claims, 0)
                self.assertEqual(fixture.calls, [])

    def test_provider_receives_only_pinned_reference_digest_and_checksum(self):
        fixture = fixtures.GuardedHsmTests(); fixture.setUp()
        delegate = fixture.config['transport']; seen = []
        class Transport:
            def exchange(self, version, operation, body=None):
                seen.append((version, operation))
                if version != fixtures.VERSION: raise AssertionError()
                if operation == 'metadata':
                    if body is not None: raise AssertionError()
                elif operation == 'sign':
                    if set(body) != {'digest', 'digestCrc32c'} or set(body['digest']) != {'sha256'}:
                        raise AssertionError()
                else: raise AssertionError()
                return delegate.exchange(version, operation, body)
        fixture.config['transport'] = Transport()
        fixture.signer = ExecutionHsmSigner(**fixture.config)
        self.assertEqual(len(fixture.sign()), 64)
        self.assertEqual(seen, [(fixtures.VERSION, 'metadata'),
                                (fixtures.VERSION, 'sign')])

    def test_provider_cannot_substitute_the_internal_signing_key(self):
        fixture = fixtures.GuardedHsmTests(); fixture.setUp()
        fixture.key = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(CustodyDenied): fixture.sign()
        self.assertEqual(fixture.claims, 1)
        self.assertEqual(fixture.calls, ['metadata', 'sign'])


if __name__ == '__main__':
    unittest.main()
