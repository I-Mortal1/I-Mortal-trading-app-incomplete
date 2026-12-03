"""Pending protected Bitget Fast API signature profile.

An independently enrolled host must supply the provider's canonical bytes and
both approved public-key fingerprints. This module has no signer or transport.
"""

from base64 import b64decode, b64encode
from hashlib import sha256

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .common import CustodyDenied, digest, hex_digest


_ERROR = 'BITGET_FAST_API_SIGNATURE_REQUIRED'
_ALGORITHM = 'SHA256withRSA'


def _enrolled_rsa_key(public_key_der, expected_sha256):
    if (type(public_key_der) is not bytes or not 1 <= len(public_key_der) <= 512
            or type(expected_sha256) is not str
            or hex_digest(expected_sha256) != sha256(public_key_der).hexdigest()):
        raise ValueError()
    key = serialization.load_der_public_key(public_key_der)
    if (not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048
            or key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            != public_key_der):
        raise ValueError()
    return key


class BitgetFastApiSignatureProfile:
    __slots__ = ('_key', 'profile_digest')

    def __setattr__(self, name, value):
        raise CustodyDenied(_ERROR)

    def __delattr__(self, name):
        raise CustodyDenied(_ERROR)

    def __init__(self, *, public_key_der, expected_key_sha256, outbound_public_key_der,
                 expected_outbound_key_sha256, canonicalization_digest):
        try:
            if (hasattr(self, '_key') or type(canonicalization_digest) is not str
                    or hex_digest(canonicalization_digest) == '0' * 64):
                raise ValueError()
            key = _enrolled_rsa_key(public_key_der, expected_key_sha256)
            outbound = _enrolled_rsa_key(outbound_public_key_der, expected_outbound_key_sha256)
            if key.public_numbers().n == outbound.public_numbers().n:
                raise ValueError()
            profile = {'protocol': 'imortal-bitget-fast-api-signature-profile-v2',
                       'outbound_algorithm': _ALGORITHM, 'callback_algorithm': _ALGORITHM,
                       'outbound_key_sha256': expected_outbound_key_sha256,
                       'callback_key_sha256': expected_key_sha256,
                       'canonicalization_digest': canonicalization_digest}
            object.__setattr__(self, '_key', key)
            object.__setattr__(self, 'profile_digest', digest(profile))
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def verify_callback(self, canonical_message, signature_b64):
        try:
            if (type(canonical_message) is not bytes or not 1 <= len(canonical_message) <= 16384
                    or type(signature_b64) is not str or len(signature_b64) != 344):
                raise ValueError()
            signature = b64decode(signature_b64, validate=True)
            if len(signature) != 256 or b64encode(signature).decode('ascii') != signature_b64:
                raise ValueError()
            self._key.verify(signature, canonical_message, padding.PKCS1v15(), hashes.SHA256())
            return True
        except Exception:
            raise CustodyDenied(_ERROR) from None
