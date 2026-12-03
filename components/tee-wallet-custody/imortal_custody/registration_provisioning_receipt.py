"""Verify public provisioning receipts using independently enrolled trust pins.

The protected issuer supplies current request state and pinned verifier keys.
It must independently recheck the authorities, consume the challenge durably,
and reconcile the membership and lifecycle stores before allowing activation.
"""
from dataclasses import dataclass
import hashlib

from .authentication_snapshot_signatures import _public, _signature, _verify
from .common import CustodyDenied, canonical, strict_json
from .registration_provisioning_binding import bind_registration_provisioning_receipt


_PROTOCOL = 'imortal-registration-provisioning-receipt-v1'
_AUDIENCE = 'imortal-protected-registration-issuer'
_MEMBERSHIP_DOMAIN = b'I-MORTAL:REGISTRATION-PROVISIONING:MEMBERSHIP:V1\n'
_HARDWARE_DOMAIN = b'I-MORTAL:REGISTRATION-PROVISIONING:HARDWARE:V1\n'
_FIELDS = frozenset({'protocol', 'audience', 'binding', 'issued_at', 'expires_at'})
_SIGNATURES = frozenset({'membership_signature', 'hardware_signature'})


@dataclass(frozen=True, slots=True)
class SignatureCheckedProvisioningReceipt:
    binding_sha256: str
    receipt_sha256: str
    expires_at: int


def check_registration_provisioning_receipt(
    receipt_wire, *, expected, membership_spki, hardware_spki, trusted_clock,
) -> SignatureCheckedProvisioningReceipt:
    """Check independently authenticated membership and hardware statements."""
    try:
        if (type(receipt_wire) is not bytes or not 1 <= len(receipt_wire) <= 4096
                or any(type(key) is not bytes or len(key) != 91 for key in (membership_spki, hardware_spki))
                or membership_spki == hardware_spki or not callable(trusted_clock)):
            raise ValueError()
        before = trusted_clock()
        receipt = strict_json(receipt_wire.decode('utf-8', 'strict'))
        if (type(receipt) is not dict or set(receipt) != _FIELDS | _SIGNATURES
                or receipt['protocol'] != _PROTOCOL or receipt['audience'] != _AUDIENCE
                or canonical(receipt) != receipt_wire):
            raise ValueError()
        binding = receipt['binding']
        binding_hash = bind_registration_provisioning_receipt(binding, expected=expected, now=before)
        issued, expires = receipt['issued_at'], receipt['expires_at']
        if (type(issued) is not int or type(expires) is not int
                or not binding['issued_at'] <= issued <= before < expires <= binding['expires_at']):
            raise ValueError()

        statement = canonical({field: receipt[field] for field in _FIELDS})
        membership = _public(membership_spki)
        hardware = _public(hardware_spki)
        _verify(membership, _signature(receipt['membership_signature']), _MEMBERSHIP_DOMAIN + statement)
        _verify(hardware, _signature(receipt['hardware_signature']), _HARDWARE_DOMAIN + statement)

        after = trusted_clock()
        if type(after) is not int or not before <= after < expires:
            raise ValueError()
        return SignatureCheckedProvisioningReceipt(
            binding_hash, hashlib.sha256(receipt_wire).hexdigest(), expires,
        )
    except Exception:
        raise CustodyDenied('REGISTRATION_PROVISIONING_RECEIPT_DENIED') from None
