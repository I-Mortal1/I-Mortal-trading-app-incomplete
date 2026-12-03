"""Dedicated shared-recovery digest adapter; no key import, export or activation."""
import re
from imortal_custody.common import CustodyDenied, hex_digest
from imortal_custody.google_hsm import GoogleHsmDigestSigner
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing


class GoogleHsmSharedRecoveryDigestAdapter:
    PURPOSE = 'shared-account-recovery-authorization'

    def __init__(self, *, signer, key_version, public_key_fingerprint, resolve_authorization):
        try:
            if (type(signer) is not GoogleHsmDigestSigner or type(key_version) is not str
                    or not re.fullmatch(r'projects/[a-z][a-z0-9-]{4,61}[a-z0-9]/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/shared-recovery-authorization/cryptoKeyVersions/[1-9][0-9]*', key_version)
                    or not callable(resolve_authorization)):
                raise ValueError()
            self.signer, self.version = signer, key_version
            self.fingerprint = hex_digest(public_key_fingerprint)
            self.resolve = resolve_authorization
            self._pins = (signer, key_version, self.fingerprint, resolve_authorization,
                          signer.transport, signer.public_key, signer.verify_provenance)
            self._profile()
        except Exception:
            raise CustodyDenied('DEDICATED_SHARED_RECOVERY_HSM_REQUIRED') from None

    def __repr__(self):
        return 'GoogleHsmSharedRecoveryDigestAdapter [public-reference-only]'

    def _profile(self):
        pins=self._pins
        if type(pins) is not tuple or len(pins)!=7:raise ValueError()
        current = (self.signer, self.version, self.fingerprint, self.resolve,
                   self.signer.transport, self.signer.public_key, self.signer.verify_provenance)
        if (self._pins is not pins or any(a is not b for a, b in zip(pins, current))
                or any(type(value) is not str for value in (self.version,self.fingerprint,self.signer.version,self.signer.fingerprint,self.signer.algorithm))
                or self.signer.version != self.version
                or self.signer.fingerprint != self.fingerprint
                or self.signer.algorithm != 'EC_SIGN_P256_SHA256'):
            raise ValueError()

    def __call__(self, *, issuer_fingerprint, purpose, digest, authorize):
        require_accepted_treasury_jit_signing()
        try:
            pins=self._pins
            if (type(issuer_fingerprint) is not str or type(purpose) is not str
                    or issuer_fingerprint != self.fingerprint or purpose != self.PURPOSE
                    or type(digest) is not bytes or len(digest) != 32 or not callable(authorize)):
                raise ValueError()
            def check():
                if self._pins is not pins:raise ValueError()
                self._profile()
                if authorize() is not None:
                    raise ValueError()
                self._profile()
                if self._pins is not pins:raise ValueError()
            check()
            approval = self.resolve(key_version=self.version, issuer_fingerprint=self.fingerprint,
                                    purpose=self.PURPOSE, message_digest=digest.hex(), authorize=authorize)
            if approval is None or type(approval) is bool:
                raise ValueError()
            check()
            # The signer independently checks provenance, metadata, CRC and signature.
            # A digest is NOT a signing key. The private key remains inside the HSM.
            signature = self.signer.sign(digest, approval)
            check()
            if type(signature) is not bytes or len(signature) != 64:
                raise ValueError()
            return signature
        except Exception:
            raise CustodyDenied('SHARED_RECOVERY_HSM_DENIED_OR_UNCERTAIN') from None
