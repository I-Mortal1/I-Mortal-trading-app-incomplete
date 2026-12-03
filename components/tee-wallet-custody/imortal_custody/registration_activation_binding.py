"""Construct the exact commit binding for protected registration reconciliation."""
from dataclasses import asdict, dataclass, replace

from .account_lifecycle_postgres import AccountLifecycleSnapshot
from .common import CustodyDenied, digest, hex_digest
from .registration_provisioning_binding import (
    RegistrationProvisioningBinding, _snapshot, bind_registration_provisioning_receipt,
)


@dataclass(frozen=True, slots=True)
class RegistrationActivationBinding:
    challenge_ref: str
    provisioning_binding_sha256: str
    provisioning_receipt_sha256: str
    receipt_expires_at: int
    operation_ref: str
    expected_pending: AccountLifecycleSnapshot
    expected_active: AccountLifecycleSnapshot


def describe_registration_activation(
    *, pending, provisioning, provisioning_receipt_sha256, receipt_expires_at,
    profile_commit_ref, membership_event_ref, operation_ref, activation_time,
) -> RegistrationActivationBinding:
    """Derive one pending operation and its exact expected active readback.

    The protected reconciler supplies the original pending operation's inputs.
    It must verify the anchored burn and committed membership, revalidate
    current authority, and reconcile the same operation after uncertain writes.
    This descriptor performs no effects.
    """
    try:
        if type(pending) is not AccountLifecycleSnapshot or type(provisioning) is not RegistrationProvisioningBinding:
            raise ValueError()
        pending = replace(pending)
        provisioning = _snapshot(provisioning)
        binding_hash = bind_registration_provisioning_receipt(
            asdict(provisioning), expected=provisioning, now=activation_time,
        )
        if (pending.status != 'migration_pending' or pending.account_ref != provisioning.account_ref
                or provisioning.device_authorization_epoch <= pending.device_authorization_epoch
                or max(pending.revision, pending.authorization_epoch) >= 2**63 - 1
                or activation_time < pending.updated_at
                or type(receipt_expires_at) is not int
                or not activation_time < receipt_expires_at <= provisioning.expires_at
                or type(membership_event_ref) is not str or membership_event_ref != provisioning.device_event_ref):
            raise ValueError()
        refs = (
            profile_commit_ref, provisioning_receipt_sha256, operation_ref, membership_event_ref,
            pending.account_ref, provisioning.registration_ref, provisioning.challenge_ref,
        )
        if (any(type(ref) is not str or hex_digest(ref) == '0' * 64 for ref in refs)
                or len(set(refs)) != len(refs)):
            raise ValueError()

        commit_ref = digest({
            'protocol': 'imortal-registration-activation-commit-v1',
            'account_ref': pending.account_ref,
            'operation_ref': operation_ref,
            'profile_commit_ref': profile_commit_ref,
            'membership_event_ref': membership_event_ref,
            'provisioning_binding_sha256': binding_hash,
            'provisioning_receipt_sha256': provisioning_receipt_sha256,
            'receipt_expires_at': receipt_expires_at,
            'previous_lifecycle_revision': pending.revision,
            'previous_authorization_epoch': pending.authorization_epoch,
            'previous_device_authorization_epoch': pending.device_authorization_epoch,
            'activation_time': activation_time,
        })
        active = AccountLifecycleSnapshot(
            pending.account_ref, 'active', pending.revision + 1, pending.authorization_epoch + 1,
            provisioning.device_authorization_epoch, activation_time, commit_ref, None, None,
        )
        return RegistrationActivationBinding(
            provisioning.challenge_ref, binding_hash, provisioning_receipt_sha256,
            receipt_expires_at, operation_ref, pending, active,
        )
    except Exception:
        raise CustodyDenied('REGISTRATION_ACTIVATION_BINDING_DENIED') from None
