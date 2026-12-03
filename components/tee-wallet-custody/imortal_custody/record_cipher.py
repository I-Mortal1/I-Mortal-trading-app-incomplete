"""AES-256-GCM for PRIVATE RECORD DATA inside an attested workload.

Not wallet signing custody: record DEKs are separate from non-exportable HSM
wallet keys. No default key, environment key, disk key, or production bypass.
The release authority must independently validate current attestation, exact
scope, purpose and operation on every call. Python cannot guarantee zeroization.
"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .common import CustodyDenied

class AttestedRecordCipher:
    def __init__(self,*,release_authority=None):self.release=release_authority
    def _cipher(self,scope,operation,aad):
        try:
            if self.release is None or aad!=scope.associated_data():raise ValueError()
            # Implementations release only the requested DATA key into this
            # protected process; they must never accept an owner/signing key.
            key=self.release.release_record_dek(scope=scope,operation=operation)
            if not isinstance(key,bytes) or len(key)!=32:raise ValueError()
            return AESGCM(key)
        except Exception:raise CustodyDenied('ATTESTED_RECORD_KEY_RELEASE_REQUIRED') from None
    def seal(self,scope,plaintext,aad):
        cipher=self._cipher(scope,'seal',aad)
        if not isinstance(plaintext,bytes) or len(plaintext)>66560:raise CustodyDenied('INVALID_RECORD_FRAME')
        nonce=os.urandom(12)
        return nonce,cipher.encrypt(nonce,plaintext,aad)
    def open(self,scope,nonce,ciphertext,aad):
        cipher=self._cipher(scope,'open',aad)
        try:
            if not isinstance(nonce,bytes) or len(nonce)!=12 or not isinstance(ciphertext,bytes) or len(ciphertext)>66576:raise ValueError()
            return cipher.decrypt(nonce,ciphertext,aad)
        except Exception:raise CustodyDenied('RECORD_AEAD_REJECTED') from None
