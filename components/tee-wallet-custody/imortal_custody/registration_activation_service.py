"""Candidate protected composition for committing one registration activation."""
import hashlib
import threading

from .account_lifecycle_postgres import AccountLifecycleSnapshot
from .common import CustodyDenied
from .registration_activation_binding import describe_registration_activation
from .registration_activation_journal import (
    AnchoredRegistrationActivationJournal, RegistrationActivationIntent, _decode, _record,
)
from .registration_activation_postgres import RegistrationActivationPostgresWriter
from .registration_provisioning_receipt import SignatureCheckedProvisioningReceipt
from .registration_provisioning_replay import AnchoredRegistrationProvisioningReplay
from .sql_transaction_state import sql_uuid


class ProtectedRegistrationActivation:
    """Compose dedicated leases supplied by the protected host.

    The host resolves the intent and profile identity independently of the
    client. Its currentness verifier checks the root authorization, profile
    commit and current membership. The writer performs its own revalidation.
    """

    def __init__(self, *, intents, burns, writer, authorize_pending, trusted_clock):
        if (type(intents) is not AnchoredRegistrationActivationJournal
                or type(burns) is not AnchoredRegistrationProvisioningReplay
                or type(writer) is not RegistrationActivationPostgresWriter
                or writer._intents is not intents or writer._burns is not burns
                or not callable(authorize_pending) or not callable(trusted_clock)):
            raise CustodyDenied('REGISTRATION_ACTIVATION_COMPOSITION_REQUIRED')
        self._intents = intents
        self._burns = burns
        self._writer = writer
        self._authorize = authorize_pending
        self._clock = trusted_clock
        self._owner = threading.current_thread()
        self._used = False

    def _claim(self):
        if self._used or threading.current_thread() is not self._owner:
            raise CustodyDenied('REGISTRATION_ACTIVATION_SERVICE_UNAVAILABLE')
        self._used = True

    def _require_writer_binding(self):
        writer = self._writer
        if writer._intents is not self._intents or writer._burns is not self._burns:
            raise CustodyDenied('REGISTRATION_ACTIVATION_COMPOSITION_REQUIRED')
        return writer

    def activate(self, *, intent, receipt_wire, profile_record, profile_revision) -> AccountLifecycleSnapshot:
        """Record intent, consume its receipt, then commit and read back its result."""
        self._claim()
        try:
            if (type(intent) is not RegistrationActivationIntent
                    or type(receipt_wire) is not bytes or not 1 <= len(receipt_wire) <= 4096
                    or type(profile_revision) is not int or not 1 <= profile_revision < 2**63):
                raise ValueError()
            profile_record = sql_uuid(profile_record)
            intent = _decode(_record(intent), intent.operation_ref)
            if hashlib.sha256(receipt_wire).hexdigest() != intent.provisioning_receipt_sha256:
                raise ValueError()
            plan = describe_registration_activation(
                pending=intent.pending, provisioning=intent.provisioning,
                provisioning_receipt_sha256=intent.provisioning_receipt_sha256,
                receipt_expires_at=intent.receipt_expires_at, profile_commit_ref=intent.profile_commit_ref,
                membership_event_ref=intent.membership_event_ref, operation_ref=intent.operation_ref,
                activation_time=intent.activation_time,
            )
            last_time = intent.activation_time

            def require_pending_authority():
                nonlocal last_time
                before = self._clock()
                if type(before) is not int or not last_time <= before < plan.receipt_expires_at:
                    raise ValueError()
                if self._authorize(intent=intent, profile_record=profile_record,
                                   profile_revision=profile_revision, now=before) is not True:
                    raise ValueError()
                after = self._clock()
                if type(after) is not int or not before <= after < plan.receipt_expires_at:
                    raise ValueError()
                last_time = after

            writer = self._require_writer_binding()
            require_pending_authority()
            stored = AnchoredRegistrationActivationJournal.record_pending(self._intents, intent=intent)
            if type(stored) is not RegistrationActivationIntent or stored != intent:
                raise ValueError()
            require_pending_authority()
            spent = AnchoredRegistrationProvisioningReplay.verify_and_consume(
                self._burns, receipt_wire=receipt_wire, expected=intent.provisioning,
            )
            if (type(spent) is not SignatureCheckedProvisioningReceipt
                    or spent.binding_sha256 != plan.provisioning_binding_sha256
                    or spent.receipt_sha256 != plan.provisioning_receipt_sha256
                    or spent.expires_at != plan.receipt_expires_at
                    or self._require_writer_binding() is not writer):
                raise ValueError()
            result = RegistrationActivationPostgresWriter.commit(
                writer, operation_ref=intent.operation_ref,
                profile_record=profile_record, profile_revision=profile_revision,
            )
            if type(result) is not AccountLifecycleSnapshot or result != plan.expected_active:
                raise ValueError()
            return result
        except Exception:
            raise CustodyDenied('REGISTRATION_ACTIVATION_DENIED_OR_UNCERTAIN') from None

    def reconcile(self, *, operation_ref, profile_record, profile_revision) -> AccountLifecycleSnapshot:
        """Read the original operation using a fresh protected lease."""
        self._claim()
        return RegistrationActivationPostgresWriter.reconcile(
            self._require_writer_binding(), operation_ref=operation_ref,
            profile_record=profile_record, profile_revision=profile_revision,
        )
