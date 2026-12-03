"""Canonical public metadata for a protected registration provisioning receipt."""
from dataclasses import asdict, dataclass, fields

from .common import CustodyDenied, digest, hex_digest, snapshot_public_json


_HARDWARE_PROFILES = {
    'windows': 'windows-tpm',
    'linux': 'linux-tpm',
    'android': 'android-strongbox',
    'ios': 'ios-secure-enclave',
    'macos': 'macos-secure-enclave',
}
_PROTOCOL = 'imortal-registration-provisioning-binding-v1'


@dataclass(frozen=True, slots=True)
class RegistrationProvisioningBinding:
    platform: str
    hardware_profile: str
    account_ref: str
    registration_ref: str
    device_ref: str
    encryption_key_ref: str
    authentication_key_ref: str
    hardware_evidence_ref: str
    challenge_ref: str
    device_event_ref: str
    device_authorization_epoch: int
    issued_at: int
    expires_at: int


_FIELDS = frozenset(field.name for field in fields(RegistrationProvisioningBinding))


def _snapshot(value):
    if type(value) is RegistrationProvisioningBinding:
        value = {name: getattr(value, name) for name in _FIELDS}
    if type(value) is not dict or len(value) != len(_FIELDS):
        raise ValueError()
    if any(type(name) is not str or name not in _FIELDS for name in value):
        raise ValueError()
    value = snapshot_public_json(value)
    binding = RegistrationProvisioningBinding(**value)
    if (type(binding.platform) is not str or binding.platform not in _HARDWARE_PROFILES
            or type(binding.hardware_profile) is not str
            or _HARDWARE_PROFILES[binding.platform] != binding.hardware_profile):
        raise ValueError()

    references = (
        binding.account_ref, binding.registration_ref, binding.device_ref,
        binding.encryption_key_ref, binding.authentication_key_ref,
        binding.hardware_evidence_ref, binding.challenge_ref, binding.device_event_ref,
    )
    if any(type(ref) is not str for ref in references):
        raise ValueError()
    if len(set(map(hex_digest, references))) != len(references):
        raise ValueError()

    if (type(binding.device_authorization_epoch) is not int
            or not 1 <= binding.device_authorization_epoch < 2**63
            or type(binding.issued_at) is not int or type(binding.expires_at) is not int
            or not 0 <= binding.issued_at < binding.expires_at < 2**63):
        raise ValueError()
    return binding


def bind_registration_provisioning_receipt(value, *, expected: RegistrationProvisioningBinding, now: int) -> str:
    """Return the digest of matching metadata for the independent receipt verifier.

    The protected caller supplies the expected binding and trusted time. It must
    still verify hardware evidence and the committed device event, authenticate
    the receipt, and enforce durable one-use authorization before activation.
    """
    try:
        if type(value) is not dict or type(expected) is not RegistrationProvisioningBinding:
            raise ValueError()
        observed, expectation = _snapshot(value), _snapshot(expected)
        if (type(now) is not int or observed != expectation
                or not observed.issued_at <= now < observed.expires_at):
            raise ValueError()
        return digest({'protocol': _PROTOCOL, **asdict(observed)})
    except Exception:
        raise CustodyDenied('REGISTRATION_PROVISIONING_BINDING_REQUIRED') from None
