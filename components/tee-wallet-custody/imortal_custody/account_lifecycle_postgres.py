"""Lifecycle adapters for the pending v3 SQL candidate.

The protected caller supplies an exclusively leased, independently admitted
connection and a current expectation from independent authority. The adapter
compares database state with that expectation. Authority must be rechecked at
the effect boundary.
"""
from dataclasses import asdict, dataclass, replace
import threading

from .account_lifecycle_state import REQUIRED_REVOCATIONS, begin_account_deletion, describe_account_deletion
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .sql_transaction_state import require_idle_transaction, require_revision_acknowledgement


def _reference(value):
    if type(value) is not str:
        raise ValueError()
    return hex_digest(value)


def _database_reference(value):
    if type(value) is not bytes or len(value) != 32:
        raise ValueError()
    return value.hex()


def _read_lifecycle_row(connection, account_ref):
    rows = connection.execute(
        'SELECT account_ref,lifecycle_status,lifecycle_revision,authorization_epoch,'
        'device_authorization_epoch,lifecycle_updated_at,registration_commit_ref,'
        'current_operation_ref,tombstone_ref FROM imortal_auth.read_lifecycle_v3(%s)',
        (bytes.fromhex(account_ref),),
    ).fetchmany(2)
    if type(rows) is not list or len(rows) != 1:
        raise ValueError()
    return AccountLifecycleSnapshot._from_row(rows[0])


@dataclass(frozen=True, slots=True)
class AccountLifecycleSnapshot:
    account_ref: str
    status: str
    revision: int
    authorization_epoch: int
    device_authorization_epoch: int
    updated_at: int
    registration_commit_ref: str | None
    current_operation_ref: str | None
    tombstone_ref: str | None

    def __post_init__(self):
        if type(self.status) is not str or self.status not in (
            'migration_pending', 'active', 'recovery_pending', 'deletion_pending', 'deleted',
        ):
            raise ValueError()
        if any(type(value) is not int or not 1 <= value < 2**63 for value in (
            self.revision, self.authorization_epoch, self.device_authorization_epoch,
        )) or type(self.updated_at) is not int or not 0 <= self.updated_at < 2**63:
            raise ValueError()
        refs = [self.account_ref]
        for ref, required in (
            (self.registration_commit_ref, self.status != 'migration_pending'),
            (self.current_operation_ref, self.status in ('recovery_pending', 'deletion_pending', 'deleted')),
            (self.tombstone_ref, self.status == 'deleted'),
        ):
            if required:
                refs.append(ref)
            elif ref is not None:
                raise ValueError()
        if len(set(map(_reference, refs))) != len(refs):
            raise ValueError()

    @classmethod
    def _from_row(cls, row):
        if type(row) is not tuple or len(row) != 9:
            raise ValueError()
        return cls(
            _database_reference(row[0]), *row[1:6],
            *(_database_reference(value) if value is not None else None for value in row[6:]),
        )


@dataclass(frozen=True, slots=True)
class AccountDeletionRevocation:
    domain: str
    receipt_ref: str | None
    receipt_digest: str | None
    completed_at: int | None


def bind_account_deletion_revocation(
    *, pending, request_ref, authorization_receipt_ref, domain, receipt_ref,
    scope_digest, evidence_digest, observed_at, record_at,
) -> AccountDeletionRevocation:
    """Bind independently verified revocation evidence to one pending deletion."""
    try:
        if type(pending) is not AccountLifecycleSnapshot:
            raise ValueError()
        state = replace(pending)
        if (state.status != 'deletion_pending' or type(domain) is not str
                or domain not in REQUIRED_REVOCATIONS
                or type(observed_at) is not int or type(record_at) is not int
                or not state.updated_at <= observed_at <= record_at < 2**63):
            raise ValueError()
        refs = (state.account_ref, state.registration_commit_ref, state.current_operation_ref,
                request_ref, authorization_receipt_ref, receipt_ref, scope_digest, evidence_digest)
        distinct = set(map(_reference, refs))
        if len(distinct) != len(refs) or '0' * 64 in distinct:
            raise ValueError()
        receipt_digest = digest({
            'protocol': 'imortal-account-deletion-revocation-receipt-v1',
            'account_ref': state.account_ref,
            'registration_commit_ref': state.registration_commit_ref,
            'operation_ref': state.current_operation_ref,
            'request_ref': request_ref,
            'authorization_receipt_ref': authorization_receipt_ref,
            'lifecycle_revision': state.revision,
            'authorization_epoch': state.authorization_epoch,
            'device_authorization_epoch': state.device_authorization_epoch,
            'deletion_started_at': state.updated_at,
            'domain': domain,
            'receipt_ref': receipt_ref,
            'scope_digest': scope_digest,
            'evidence_digest': evidence_digest,
            'observed_at': observed_at,
            'record_at': record_at,
        })
        return AccountDeletionRevocation(domain, receipt_ref, receipt_digest, record_at)
    except Exception:
        raise CustodyDenied('ACCOUNT_DELETION_REVOCATION_BINDING_DENIED') from None


@dataclass(frozen=True, slots=True)
class AccountDeletionStart:
    request_ref: str
    authorization_receipt_ref: str
    expected_active: AccountLifecycleSnapshot
    expected_pending: AccountLifecycleSnapshot


@dataclass(frozen=True, slots=True)
class AccountDeletionCompletion:
    request_ref: str
    authorization_receipt_ref: str
    final_readback_ref: str
    expected_deleted: AccountLifecycleSnapshot


def _complete_deletion_receipts(rows, *, references, started_at, completed_at):
    if type(rows) is not tuple or len(rows) != len(REQUIRED_REVOCATIONS):
        raise ValueError()
    seen = set(references)
    receipts = {}
    for row in rows:
        if type(row) is not AccountDeletionRevocation:
            raise ValueError()
        item = replace(row)
        if (type(item.domain) is not str or item.domain not in REQUIRED_REVOCATIONS
                or item.domain in receipts or type(item.completed_at) is not int
                or not started_at <= item.completed_at <= completed_at):
            raise ValueError()
        for value in (item.receipt_ref, item.receipt_digest):
            ref = _reference(value)
            if ref in seen or ref == '0' * 64:
                raise ValueError()
            seen.add(ref)
        receipts[item.domain] = item
    return tuple(receipts[domain] for domain in REQUIRED_REVOCATIONS)


def describe_account_deletion_completion(
    *, pending, request_ref, authorization_receipt_ref, independent_readback_ref,
    observed_revocations, verified_revocations, completed_at,
) -> AccountDeletionCompletion:
    """Derive a terminal expectation from separately verified evidence and database rows."""
    try:
        if type(pending) is not AccountLifecycleSnapshot:
            raise ValueError()
        state = replace(pending)
        if (state.status != 'deletion_pending' or state.revision >= 2**63 - 1
                or type(completed_at) is not int or not state.updated_at <= completed_at < 2**63):
            raise ValueError()
        refs = (state.account_ref, state.registration_commit_ref, state.current_operation_ref,
                request_ref, authorization_receipt_ref, independent_readback_ref)
        distinct = set(map(_reference, refs))
        if len(distinct) != len(refs) or '0' * 64 in distinct:
            raise ValueError()
        bounds = dict(references=distinct, started_at=state.updated_at, completed_at=completed_at)
        observed = _complete_deletion_receipts(observed_revocations, **bounds)
        if observed != _complete_deletion_receipts(verified_revocations, **bounds):
            raise ValueError()
        final_ref = digest({
            'protocol': 'imortal-account-deletion-final-readback-v1',
            'pending': asdict(state),
            'request_ref': request_ref,
            'authorization_receipt_ref': authorization_receipt_ref,
            'independent_readback_ref': independent_readback_ref,
            'revocations': [asdict(item) for item in observed],
            'completed_at': completed_at,
        })
        tombstone = digest({
            'protocol': 'imortal-account-deletion-sql-tombstone-v1',
            'account_ref': state.account_ref,
            'operation_ref': state.current_operation_ref,
            'final_readback_ref': final_ref,
        })
        deleted = replace(state, status='deleted', revision=state.revision + 1,
                          updated_at=completed_at, tombstone_ref=tombstone)
        return AccountDeletionCompletion(request_ref, authorization_receipt_ref, final_ref, deleted)
    except Exception:
        raise CustodyDenied('ACCOUNT_DELETION_COMPLETION_BINDING_DENIED') from None


def describe_account_deletion_start(
    *, state, expected, challenge_ref, owner_device_ref, session_binding_ref, request_ref,
    authorization_receipt_ref, issued_at, expires_at, write_at,
) -> AccountDeletionStart:
    """Derive before/after SQL state for an original, retained write time.

    The protected writer must verify proof and replay. Reconciliation must
    reconstruct the original expectation without submitting another write.
    """
    try:
        if type(expected) is not AccountLifecycleSnapshot:
            raise ValueError()
        active = replace(expected)
        current = snapshot_public_json(state)
        resolved_request = describe_account_deletion(
            current, challenge_ref=challenge_ref, owner_device_ref=owner_device_ref,
            session_binding_ref=session_binding_ref, issued_at=issued_at, expires_at=expires_at,
            now=write_at,
        )
        observed = AccountLifecycleSnapshot(
            current['account_ref'], current['status'], current['revision'],
            current['authorization_epoch'], current['device_authorization_epoch'],
            current['updated_at'], current['registration_commit_ref'], None, None,
        )
        if (observed != active or type(request_ref) is not str or request_ref != resolved_request
                or active.revision >= 2**63 - 2):
            raise ValueError()
        operation_ref = digest({
            'protocol': 'imortal-account-deletion-operation-v1',
            'account_ref': active.account_ref,
            'request_ref': request_ref,
        })
        refs = {active.account_ref, active.registration_commit_ref, challenge_ref, owner_device_ref,
                session_binding_ref, request_ref, operation_ref}
        if (_reference(authorization_receipt_ref) in refs or authorization_receipt_ref == '0' * 64
                or len(refs) != 7 or '0' * 64 in refs
                or authorization_receipt_ref in (current['last_recovery_request_ref'],
                                                 current['last_recovery_device_event_ref'])):
            raise ValueError()
        pending_state = begin_account_deletion(
            current, expected_revision=active.revision, expected_epoch=active.authorization_epoch,
            expected_device_epoch=active.device_authorization_epoch, deletion_request_ref=request_ref,
            authorization_receipt_ref=authorization_receipt_ref, now=write_at,
        )
        pending = AccountLifecycleSnapshot(
            active.account_ref, pending_state['status'], pending_state['revision'],
            pending_state['authorization_epoch'], pending_state['device_authorization_epoch'],
            pending_state['updated_at'], active.registration_commit_ref, operation_ref, None,
        )
        return AccountDeletionStart(request_ref, authorization_receipt_ref, active, pending)
    except Exception:
        raise CustodyDenied('ACCOUNT_DELETION_START_BINDING_DENIED') from None


class AccountLifecyclePostgresReader:
    def __init__(self, *, connection):
        self._connection = connection

    def read_current(self, *, expected: AccountLifecycleSnapshot) -> AccountLifecycleSnapshot:
        """Read one committed lifecycle row and require an exact independent match."""
        try:
            if type(expected) is not AccountLifecycleSnapshot:
                raise ValueError()
            # Copy and validate before opening a transaction, retaining only
            # plain immutable values for comparison after the read.
            expectation = replace(expected)
            connection = self._connection
            require_idle_transaction(connection)
            with connection.transaction():
                connection.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY')
                connection.execute(
                    "SELECT pg_catalog.set_config('imortal.account_ref',%s,true)",
                    (expectation.account_ref,),
                )
                observed = _read_lifecycle_row(connection, expectation.account_ref)
                if observed != expectation:
                    raise ValueError()
            require_idle_transaction(connection)
            return observed
        except Exception:
            raise CustodyDenied('ACCOUNT_LIFECYCLE_READ_DENIED') from None

    def read_deletion(self, *, expected: AccountLifecycleSnapshot, request_ref: str,
                      authorization_receipt_ref: str, final_readback_ref: str | None
                      ) -> tuple[AccountDeletionRevocation, ...]:
        """Check committed deletion progress in one snapshot for protected reconciliation."""
        try:
            if type(expected) is not AccountLifecycleSnapshot:
                raise ValueError()
            expectation = replace(expected)
            if expectation.status not in ('deletion_pending', 'deleted'):
                raise ValueError()
            terminal = expectation.status == 'deleted'
            refs = [expectation.account_ref, expectation.registration_commit_ref,
                    expectation.current_operation_ref, request_ref, authorization_receipt_ref]
            if terminal:
                refs.extend((expectation.tombstone_ref, final_readback_ref))
            elif final_readback_ref is not None:
                raise ValueError()
            seen = set(map(_reference, refs))
            if len(seen) != len(refs) or '0' * 64 in seen:
                raise ValueError()

            connection = self._connection
            require_idle_transaction(connection)
            with connection.transaction():
                connection.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                connection.execute(
                    "SELECT pg_catalog.set_config('imortal.account_ref',%s,true)",
                    (expectation.account_ref,),
                )
                if _read_lifecycle_row(connection, expectation.account_ref) != expectation:
                    raise ValueError()
                domains = sorted(REQUIRED_REVOCATIONS)
                rows = connection.execute(
                    'SELECT lifecycle_status,lifecycle_revision,authorization_epoch,device_authorization_epoch,'
                    'authorization_receipt_ref,final_readback_ref,tombstone_ref,domain,receipt_ref,receipt_digest,'
                    'completed_at FROM imortal_auth.read_deletion_v3(%s,%s,%s) ORDER BY domain COLLATE "C"',
                    tuple(map(bytes.fromhex, (expectation.account_ref, expectation.current_operation_ref,
                                             request_ref))),
                ).fetchmany(len(domains) + 1)
                if type(rows) is not list or len(rows) != len(domains):
                    raise ValueError()
                header = (expectation.status, expectation.revision, expectation.authorization_epoch,
                          expectation.device_authorization_epoch, bytes.fromhex(authorization_receipt_ref),
                          bytes.fromhex(final_readback_ref) if terminal else None,
                          bytes.fromhex(expectation.tombstone_ref) if terminal else None)
                revocations = []
                for domain, row in zip(domains, rows, strict=True):
                    if (type(row) is not tuple or len(row) != 11
                            or any(type(value) is not type(wanted) for value, wanted in zip(row[:8], (*header, domain)))
                            or row[:8] != (*header, domain)):
                        raise ValueError()
                    receipt, receipt_digest, completed_at = row[8:]
                    if not terminal and receipt is None and receipt_digest is None and completed_at is None:
                        revocations.append(AccountDeletionRevocation(domain, None, None, None))
                        continue
                    receipt = _database_reference(receipt)
                    receipt_digest = _database_reference(receipt_digest)
                    if (receipt in seen or '0' * 64 in (receipt, receipt_digest)
                            or type(completed_at) is not int or not 0 <= completed_at < 2**63
                            or (terminal and completed_at > expectation.updated_at)
                            or (not terminal and completed_at < expectation.updated_at)):
                        raise ValueError()
                    seen.add(receipt)
                    revocations.append(AccountDeletionRevocation(domain, receipt, receipt_digest, completed_at))
            require_idle_transaction(connection)
            return tuple(revocations)
        except Exception:
            raise CustodyDenied('ACCOUNT_DELETION_READ_DENIED') from None


class AccountDeletionPostgresWriter:
    """Unselected candidate. Only a protected host may supply the authority and leases."""

    def __init__(self, *, connection, reader, journal, replay_stream, revalidate, trusted_clock):
        from .I_Mortal_checkpoint_client import SignedCheckpointClient
        from .journal import AuthorizationJournal

        if (type(reader) is not AccountLifecyclePostgresReader or reader._connection is connection
                or type(journal) is not AuthorizationJournal
                or type(journal.anchor) is not SignedCheckpointClient
                or type(replay_stream) is not str or replay_stream != journal.stream
                or not callable(revalidate) or not callable(trusted_clock)):
            raise CustodyDenied('ACCOUNT_DELETION_PROTECTED_PORTS_REQUIRED')
        self._connection = connection
        self._reader = reader
        self._read_connection = reader._connection
        self._journal = journal
        self._anchor = journal.anchor
        self._stream = replay_stream
        self._revalidate = revalidate
        self._clock = trusted_clock
        self._owner = threading.current_thread()
        self._attempted = False

    def start(self, *, state, expected, challenge_ref, owner_device_ref, session_binding_ref,
              request_ref, authorization_receipt_ref, issued_at, expires_at,
              authorization_expires_at, write_at) -> AccountLifecycleSnapshot:
        """Burn and attempt one deletion start. Resolve ambiguity through a separate reader."""
        from .journal import AuthorizationJournal

        if self._attempted or threading.current_thread() is not self._owner:
            raise CustodyDenied('ACCOUNT_DELETION_WRITER_UNAVAILABLE')
        self._attempted = True
        try:
            plan = describe_account_deletion_start(
                state=state, expected=expected, challenge_ref=challenge_ref, owner_device_ref=owner_device_ref,
                session_binding_ref=session_binding_ref, request_ref=request_ref,
                authorization_receipt_ref=authorization_receipt_ref, issued_at=issued_at,
                expires_at=expires_at, write_at=write_at,
            )
            if (type(authorization_expires_at) is not int
                    or not write_at < authorization_expires_at <= expires_at):
                raise ValueError()
            connection, journal, reader = self._connection, self._journal, self._reader
            anchor, stream, clock, authorize = self._anchor, self._stream, self._clock, self._revalidate
            last_time = write_at

            def require_time():
                nonlocal last_time
                now = clock()
                if (journal.anchor is not anchor or journal.stream != stream
                        or reader._connection is not self._read_connection
                        or connection is not self._connection
                        or type(now) is not int or not last_time <= now < authorization_expires_at):
                    raise ValueError()
                last_time = now
                return now

            def require_current():
                before = require_time()
                if authorize(plan=plan, owner_device_ref=owner_device_ref, session_binding_ref=session_binding_ref,
                             challenge_ref=challenge_ref, expires_at=authorization_expires_at, now=before) is not True:
                    raise ValueError()
                require_time()

            require_idle_transaction(connection)
            require_current()
            AuthorizationJournal.burn_account_deletion_challenge(
                journal, expected_stream=stream, challenge_ref=challenge_ref, intent_ref=plan.request_ref,
                authorization_receipt_ref=plan.authorization_receipt_ref, issued_at=issued_at,
                expires_at=authorization_expires_at, current_time=require_time,
            )
            active, pending = plan.expected_active, plan.expected_pending
            require_idle_transaction(connection)
            with connection.transaction():
                connection.execute(
                    "SELECT pg_catalog.set_config('imortal.account_ref',%s,true)",
                    (active.account_ref,),
                )
                require_current()
                row = connection.execute(
                    'SELECT imortal_auth.begin_deletion_v3(%s,%s,%s,%s,%s,%s,%s,%s)',
                    (bytes.fromhex(active.account_ref), active.revision, active.authorization_epoch,
                     active.device_authorization_epoch, bytes.fromhex(plan.request_ref),
                     bytes.fromhex(pending.current_operation_ref),
                     bytes.fromhex(plan.authorization_receipt_ref), pending.updated_at),
                ).fetchone()
                require_revision_acknowledgement(row, pending.revision)
                require_current()
            require_idle_transaction(connection)
            require_time()
            AccountLifecyclePostgresReader.read_deletion(
                reader, expected=pending, request_ref=plan.request_ref,
                authorization_receipt_ref=plan.authorization_receipt_ref, final_readback_ref=None,
            )
            require_time()
            return pending
        except Exception:
            raise CustodyDenied('ACCOUNT_DELETION_START_DENIED_OR_UNCERTAIN') from None


class AccountDeletionPostgresRevocationRecorder:
    """Unselected recorder. A protected verifier must admit each domain receipt."""

    def __init__(self, *, connection, reader, revalidate, trusted_clock):
        if (type(reader) is not AccountLifecyclePostgresReader or reader._connection is connection
                or not callable(revalidate) or not callable(trusted_clock)):
            raise CustodyDenied('ACCOUNT_DELETION_PROTECTED_REVOCATION_PORTS_REQUIRED')
        self._connection = connection
        self._reader = reader
        self._read_connection = reader._connection
        self._revalidate = revalidate
        self._clock = trusted_clock
        self._owner = threading.current_thread()
        self._attempted = False

    def record(self, *, pending, request_ref, authorization_receipt_ref, domain, receipt_ref,
               scope_digest, evidence_digest, observed_at, record_at, issued_at, expires_at
               ) -> AccountDeletionRevocation:
        """Record one checked receipt and verify it through a separate read lease."""
        if self._attempted or threading.current_thread() is not self._owner:
            raise CustodyDenied('ACCOUNT_DELETION_REVOCATION_RECORDER_UNAVAILABLE')
        self._attempted = True
        try:
            if (type(pending) is not AccountLifecycleSnapshot
                    or any(type(value) is not int for value in (record_at, issued_at, expires_at))
                    or not 0 <= issued_at <= record_at < expires_at < 2**63
                    or expires_at - issued_at > 60):
                raise ValueError()
            state = replace(pending)
            receipt = bind_account_deletion_revocation(
                pending=state, request_ref=request_ref, authorization_receipt_ref=authorization_receipt_ref,
                domain=domain, receipt_ref=receipt_ref, scope_digest=scope_digest,
                evidence_digest=evidence_digest, observed_at=observed_at, record_at=record_at,
            )
            connection, reader, clock = self._connection, self._reader, self._clock
            authorize = self._revalidate
            last_time = record_at

            def require_time():
                nonlocal last_time
                now = clock()
                if (connection is not self._connection or reader._connection is not self._read_connection
                        or type(now) is not int or not last_time <= now < expires_at):
                    raise ValueError()
                last_time = now
                return now

            def require_current():
                before = require_time()
                if authorize(pending=state, request_ref=request_ref, authorization_receipt_ref=authorization_receipt_ref,
                             receipt=receipt, scope_digest=scope_digest, evidence_digest=evidence_digest,
                             observed_at=observed_at, issued_at=issued_at, expires_at=expires_at, now=before) is not True:
                    raise ValueError()
                require_time()

            def read_domain():
                rows = AccountLifecyclePostgresReader.read_deletion(
                    reader, expected=state, request_ref=request_ref,
                    authorization_receipt_ref=authorization_receipt_ref, final_readback_ref=None,
                )
                return next(row for row in rows if row.domain == domain)

            require_idle_transaction(connection)
            require_time()
            if read_domain() != AccountDeletionRevocation(domain, None, None, None):
                raise ValueError()
            require_current()
            require_idle_transaction(connection)
            with connection.transaction():
                connection.execute(
                    "SELECT pg_catalog.set_config('imortal.account_ref',%s,true)",
                    (state.account_ref,),
                )
                require_current()
                row = connection.execute(
                    'SELECT imortal_auth.record_deletion_revocation_v3(%s,%s,%s,%s,%s,%s)',
                    (bytes.fromhex(state.account_ref), bytes.fromhex(state.current_operation_ref), domain,
                     bytes.fromhex(receipt.receipt_ref), bytes.fromhex(receipt.receipt_digest), receipt.completed_at),
                ).fetchone()
                if type(row) is not tuple or len(row) != 1 or row[0] is not True:
                    raise ValueError()
                require_current()
            require_idle_transaction(connection)
            require_time()
            if read_domain() != receipt:
                raise ValueError()
            require_time()
            return receipt
        except Exception:
            raise CustodyDenied('ACCOUNT_DELETION_REVOCATION_DENIED_OR_UNCERTAIN') from None


class AccountDeletionPostgresFinalizer:
    """Unselected candidate for protected finalization and separate terminal readback."""

    def __init__(self, *, connection, reader, revalidate, trusted_clock):
        if (type(reader) is not AccountLifecyclePostgresReader or reader._connection is connection
                or not callable(revalidate) or not callable(trusted_clock)):
            raise CustodyDenied('ACCOUNT_DELETION_PROTECTED_FINALIZER_PORTS_REQUIRED')
        self._connection = connection
        self._reader = reader
        self._read_connection = reader._connection
        self._revalidate = revalidate
        self._clock = trusted_clock
        self._owner = threading.current_thread()
        self._attempted = False

    def finalize(self, *, pending, request_ref, authorization_receipt_ref, independent_readback_ref,
                 verified_revocations, completed_at, issued_at, expires_at) -> AccountLifecycleSnapshot:
        """Finalize one current operation. Reconcile ambiguous outcomes by reading."""
        if self._attempted or threading.current_thread() is not self._owner:
            raise CustodyDenied('ACCOUNT_DELETION_FINALIZER_UNAVAILABLE')
        self._attempted = True
        try:
            if (type(pending) is not AccountLifecycleSnapshot
                    or any(type(value) is not int for value in (completed_at, issued_at, expires_at))
                    or not 0 <= issued_at <= completed_at < expires_at < 2**63
                    or expires_at - issued_at > 60):
                raise ValueError()
            state = replace(pending)
            if state.status != 'deletion_pending':
                raise ValueError()
            connection, reader, clock = self._connection, self._reader, self._clock
            authorize = self._revalidate
            last_time = completed_at

            def require_time():
                nonlocal last_time
                now = clock()
                if (connection is not self._connection or reader._connection is not self._read_connection
                        or type(now) is not int or not last_time <= now < expires_at):
                    raise ValueError()
                last_time = now
                return now

            require_idle_transaction(connection)
            require_time()
            observed = AccountLifecyclePostgresReader.read_deletion(
                reader, expected=state, request_ref=request_ref,
                authorization_receipt_ref=authorization_receipt_ref, final_readback_ref=None,
            )
            plan = describe_account_deletion_completion(
                pending=state, request_ref=request_ref, authorization_receipt_ref=authorization_receipt_ref,
                independent_readback_ref=independent_readback_ref, verified_revocations=verified_revocations,
                observed_revocations=observed, completed_at=completed_at,
            )

            def require_current():
                before = require_time()
                if authorize(plan=plan, pending=state, issued_at=issued_at,
                             expires_at=expires_at, now=before) is not True:
                    raise ValueError()
                require_time()

            require_current()
            require_idle_transaction(connection)
            with connection.transaction():
                connection.execute(
                    "SELECT pg_catalog.set_config('imortal.account_ref',%s,true)",
                    (state.account_ref,),
                )
                require_current()
                row = connection.execute(
                    'SELECT imortal_auth.complete_deletion_v3(%s,%s,%s,%s,%s)',
                    (bytes.fromhex(state.account_ref), bytes.fromhex(state.current_operation_ref),
                     bytes.fromhex(plan.final_readback_ref), bytes.fromhex(plan.expected_deleted.tombstone_ref),
                     plan.expected_deleted.updated_at),
                ).fetchone()
                if type(row) is not tuple or len(row) != 1 or row[0] is not True:
                    raise ValueError()
                require_current()
            require_idle_transaction(connection)
            require_time()
            terminal = AccountLifecyclePostgresReader.read_deletion(
                reader, expected=plan.expected_deleted, request_ref=plan.request_ref,
                authorization_receipt_ref=plan.authorization_receipt_ref,
                final_readback_ref=plan.final_readback_ref,
            )
            if terminal != observed:
                raise ValueError()
            require_time()
            return plan.expected_deleted
        except Exception:
            raise CustodyDenied('ACCOUNT_DELETION_FINALIZATION_DENIED_OR_UNCERTAIN') from None
