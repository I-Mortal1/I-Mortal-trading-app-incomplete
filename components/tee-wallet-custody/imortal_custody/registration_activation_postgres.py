"""Candidate PostgreSQL writer for independently authorized registration activation."""
import threading

from .common import CustodyDenied
from .registration_activation_binding import describe_registration_activation
from .registration_activation_journal import AnchoredRegistrationActivationJournal
from .registration_provisioning_replay import AnchoredRegistrationProvisioningReplay
from .sql_transaction_state import require_idle_transaction, require_revision_acknowledgement, sql_uuid


_COMMIT = (
    'SELECT imortal_auth.commit_registration_v3('
    '%s,%s,%s,%s,%s,%s::uuid,%s,%s,%s,%s,%s,%s,%s,%s,%s)'
)
_READ = (
    'SELECT operation_ref,challenge_ref,authorization_receipt_ref,registration_commit_ref,'
    'device_event_ref,lifecycle_revision,authorization_epoch,device_authorization_epoch,'
    'lifecycle_updated_at FROM imortal_auth.read_registration_commit_v3(%s,%s)'
)


class RegistrationActivationPostgresWriter:
    """Use a dedicated connection supplied by the protected registration host.

    The host supplies an independently enrolled currentness verifier. It checks
    the exact intent, trusted time, receipt, profile identity and committed
    membership. The application client must never select any of these ports.
    """

    def __init__(self, *, connection, intents, burns, revalidate, trusted_clock):
        if (type(intents) is not AnchoredRegistrationActivationJournal
                or type(burns) is not AnchoredRegistrationProvisioningReplay
                or not callable(revalidate) or not callable(trusted_clock)):
            raise CustodyDenied('REGISTRATION_ACTIVATION_PROTECTED_PORTS_REQUIRED')
        self._connection = connection
        self._intents = intents
        self._burns = burns
        self._revalidate = revalidate
        self._clock = trusted_clock
        self._owner = threading.current_thread()
        self._busy = False
        self._retired = False

    def commit(self, *, operation_ref, profile_record, profile_revision):
        """Attempt the exact activation write once and verify committed readback."""
        return self._apply(operation_ref, profile_record, profile_revision, write=True)

    def reconcile(self, *, operation_ref, profile_record, profile_revision):
        """Use a fresh protected lease to read back an uncertain activation."""
        return self._apply(operation_ref, profile_record, profile_revision, write=False)

    def _apply(self, operation_ref, profile_record, profile_revision, *, write):
        if self._busy or self._retired or threading.current_thread() is not self._owner:
            raise CustodyDenied('REGISTRATION_ACTIVATION_WRITER_UNAVAILABLE')
        self._busy = True
        try:
            profile_record = sql_uuid(profile_record)
            if type(profile_revision) is not int or not 1 <= profile_revision < 2**63:
                raise ValueError()
            connection = self._connection
            require_idle_transaction(connection)
            intent = AnchoredRegistrationActivationJournal.read_pending(self._intents, operation_ref=operation_ref)
            plan = describe_registration_activation(
                pending=intent.pending, provisioning=intent.provisioning,
                provisioning_receipt_sha256=intent.provisioning_receipt_sha256,
                receipt_expires_at=intent.receipt_expires_at, profile_commit_ref=intent.profile_commit_ref,
                membership_event_ref=intent.membership_event_ref, operation_ref=intent.operation_ref,
                activation_time=intent.activation_time,
            )
            last_time = intent.activation_time

            def require_current():
                nonlocal last_time
                before = self._clock()
                if type(before) is not int or not last_time <= before < plan.receipt_expires_at:
                    raise ValueError()
                if self._revalidate(intent=intent, profile_record=profile_record,
                                    profile_revision=profile_revision, now=before) is not True:
                    raise ValueError()
                after = self._clock()
                if type(after) is not int or not before <= after < plan.receipt_expires_at:
                    raise ValueError()
                last_time = after

            require_current()
            if AnchoredRegistrationProvisioningReplay.verify_burn_readback(
                self._burns, challenge_ref=plan.challenge_ref, binding_sha256=plan.provisioning_binding_sha256,
                receipt_sha256=plan.provisioning_receipt_sha256, expires_at=plan.receipt_expires_at,
            ) is not True:
                raise ValueError()
            pending, active = plan.expected_pending, plan.expected_active
            account = bytes.fromhex(pending.account_ref)
            scope = "SELECT pg_catalog.set_config('imortal.account_ref',%s,true)"
            expected_readback = tuple(bytes.fromhex(ref) for ref in (
                plan.operation_ref, plan.challenge_ref, intent.authorization_receipt_ref,
                active.registration_commit_ref, intent.membership_event_ref,
            )) + (active.revision, active.authorization_epoch, active.device_authorization_epoch, active.updated_at)

            if write:
                require_idle_transaction(connection)
                with connection.transaction():
                    connection.execute(scope, (pending.account_ref,))
                    require_current()
                    row = connection.execute(_COMMIT, (
                        account, pending.revision, pending.authorization_epoch,
                        pending.device_authorization_epoch, pending.updated_at, profile_record, profile_revision,
                        expected_readback[1], expected_readback[0], expected_readback[2],
                        expected_readback[3], expected_readback[4], active.device_authorization_epoch,
                        active.updated_at, plan.receipt_expires_at,
                    )).fetchone()
                    require_revision_acknowledgement(row, active.revision)
                    require_current()

            require_idle_transaction(connection)
            require_current()
            require_idle_transaction(connection)
            with connection.transaction():
                connection.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY')
                connection.execute(scope, (pending.account_ref,))
                rows = connection.execute(_READ, (account, expected_readback[0])).fetchmany(2)
                if type(rows) is not list or len(rows) != 1:
                    raise ValueError()
                row = rows[0]
                if (type(row) is not tuple or len(row) != len(expected_readback)
                        or any(type(value) is not type(expected)
                               for value, expected in zip(row, expected_readback))
                        or row != expected_readback):
                    raise ValueError()
            require_current()
            require_idle_transaction(connection)
            if write:
                self._retired = True
            return active
        except Exception:
            self._retired = True
            code = ('REGISTRATION_ACTIVATION_WRITE_DENIED_OR_UNCERTAIN'
                    if write else 'REGISTRATION_ACTIVATION_READBACK_DENIED')
            raise CustodyDenied(code) from None
        finally:
            self._busy = False
