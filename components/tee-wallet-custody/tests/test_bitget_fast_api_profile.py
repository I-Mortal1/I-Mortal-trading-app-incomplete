"""Public verification only. RSA test vector from RFC 7515 Appendix A.2."""

from base64 import b64encode, urlsafe_b64decode
from hashlib import sha256
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from imortal_custody.bitget_fast_api_profile import BitgetFastApiSignatureProfile
from imortal_custody.common import CustodyDenied, digest


_N = ('ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx'
      'HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs'
      'D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH'
      'SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV'
      'MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8'
      'NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ')
_MESSAGE = (b'eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt'
            b'cGxlLmNvbS9pc19yb290Ijp0cnVlfQ')
_SIG = ('cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7'
        'AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4'
        'BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K'
        '0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv'
        'hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB'
        'p0igcN_IoypGlUPQGe77Rw')


def _public_der(modulus, exponent=65537):
    key = rsa.RSAPublicNumbers(exponent, modulus).public_key()
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class BitgetFastApiSignatureTests(unittest.TestCase):
    def setUp(self):
        self.modulus = int.from_bytes(urlsafe_b64decode(_N + '=='), 'big')
        self.der = _public_der(self.modulus)
        outbound_der = _public_der(self.modulus - 2)  # Synthetic public-only enrollment fixture.
        self.params = {'public_key_der': self.der, 'expected_key_sha256': sha256(self.der).hexdigest(),
                       'outbound_public_key_der': outbound_der,
                       'expected_outbound_key_sha256': sha256(outbound_der).hexdigest(),
                       'canonicalization_digest': '1' * 64}
        self.profile = BitgetFastApiSignatureProfile(**self.params)
        self.signature = b64encode(urlsafe_b64decode(_SIG + '==')).decode('ascii')

    def test_verifies_published_sha256withrsa_vector(self):
        self.assertIs(self.profile.verify_callback(_MESSAGE, self.signature), True)

    def test_binds_both_algorithm_roles_to_public_key_and_canonicalization_pins(self):
        self.assertEqual(self.profile.profile_digest, digest({
            'protocol': 'imortal-bitget-fast-api-signature-profile-v2', 'outbound_algorithm': 'SHA256withRSA',
            'outbound_key_sha256': self.params['expected_outbound_key_sha256'],
            'callback_algorithm': 'SHA256withRSA', 'callback_key_sha256': self.params['expected_key_sha256'],
            'canonicalization_digest': '1' * 64}))
        updated = BitgetFastApiSignatureProfile(**{**self.params, 'canonicalization_digest': '2' * 64})
        self.assertNotEqual(updated.profile_digest, self.profile.profile_digest)

    def test_outbound_enrollment_changes_the_profile_and_requires_its_fingerprint(self):
        outbound_der = _public_der(self.modulus - 4)
        with self.assertRaises(CustodyDenied):
            BitgetFastApiSignatureProfile(**{**self.params, 'outbound_public_key_der': outbound_der})
        updated = BitgetFastApiSignatureProfile(**{
            **self.params, 'outbound_public_key_der': outbound_der,
            'expected_outbound_key_sha256': sha256(outbound_der).hexdigest(),
        })
        self.assertNotEqual(updated.profile_digest, self.profile.profile_digest)
        self.assertTrue(updated.verify_callback(_MESSAGE, self.signature))

    def test_rejects_reuse_of_callback_modulus_across_roles(self):
        for outbound_der in (self.der, _public_der(self.modulus, exponent=3)):
            with self.assertRaises(CustodyDenied):
                BitgetFastApiSignatureProfile(**{
                    **self.params, 'outbound_public_key_der': outbound_der,
                    'expected_outbound_key_sha256': sha256(outbound_der).hexdigest(),
                })

    def test_rejects_wrong_pins_and_non_spki_key_encodings(self):
        key = serialization.load_der_public_key(self.der)
        other_der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        for changes in ({'expected_key_sha256': '0' * 64}, {'canonicalization_digest': '0' * 64},
                        {'public_key_der': other_der, 'expected_key_sha256': sha256(other_der).hexdigest()}):
            with self.assertRaises(CustodyDenied):
                BitgetFastApiSignatureProfile(**{**self.params, **changes})

    def test_rejects_modified_and_noncanonical_signatures(self):
        changed = ('A' if self.signature[0] != 'A' else 'B') + self.signature[1:]
        for value in (changed, self.signature[:-1], self.signature + '\n', _SIG + '=='):
            with self.assertRaises(CustodyDenied):
                self.profile.verify_callback(_MESSAGE, value)

    def test_rejects_changed_or_unbounded_canonical_message(self):
        for value in (_MESSAGE + b' ', b'', b'A' * 16385, bytearray(_MESSAGE)):
            with self.assertRaises(CustodyDenied):
                self.profile.verify_callback(value, self.signature)

    def test_profile_cannot_change_after_construction(self):
        with self.assertRaises(CustodyDenied):
            self.profile.profile_digest = '3' * 64
        with self.assertRaises(CustodyDenied):
            self.profile.__init__(**self.params)
        self.assertTrue(self.profile.verify_callback(_MESSAGE, self.signature))


if __name__ == '__main__':
    unittest.main()
