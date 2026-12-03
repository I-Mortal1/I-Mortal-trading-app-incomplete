"""I_Mortal UNSELECTED dedicated retirement SQL connection admission.

This is not a TEE verifier, TLS connector, database authority or production
activation switch. The measured host must supply independently accepted providers.
Connections are closed, never recycled, after each lease. No mutation is retried.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import math
import threading


class AdmissionDenied(RuntimeError):
    pass


def _transaction_status(raw):
    # Trusted driver metadata only, never wire/public JSON coercion. libpq-style
    # IntEnum carries an immutable integer; bypass user-defined __int__/__eq__.
    try:
        value = raw.info.transaction_status
        if type(value) is bool or not issubclass(type(value), int):
            raise ValueError()
        result = int.__int__(value)
        if type(result) is not int or not 0 <= result <= 4:
            raise ValueError()
        return result
    except Exception:
        raise AdmissionDenied('SQL_TRANSACTION_STATUS_INVALID') from None


def _now(clock):
    try:
        value=clock()
        if type(value) not in (int,float) or not math.isfinite(value):
            raise ValueError()
        return value
    except Exception:
        raise AdmissionDenied('SQL_LEASE_CLOCK_UNAVAILABLE') from None


@dataclass(frozen=True)
class Limits:
    maximum_connections: int
    maximum_waiters: int
    wait_seconds: float
    lease_seconds: float
    statement_ms: int
    lock_ms: int
    idle_transaction_ms: int

    def validate(self):
        for value, maximum in ((self.maximum_connections, 256), (self.maximum_waiters, 256),
                               (self.statement_ms, 60000), (self.lock_ms, 60000),
                               (self.idle_transaction_ms, 60000)):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError('INVALID_SQL_ADMISSION_LIMITS')
        for value in (self.wait_seconds, self.lease_seconds):
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 60:
                raise ValueError('INVALID_SQL_ADMISSION_LIMITS')
        if self.lock_ms > self.statement_ms:
            raise ValueError('INVALID_SQL_ADMISSION_LIMITS')


@dataclass(frozen=True)
class _Info:
    transaction_status: int


class _Cursor:
    def __init__(self, lease, cursor):
        self._lease, self._cursor = lease, cursor

    def fetchone(self):
        self._lease._check()
        try:
            result = self._cursor.fetchone()
        except Exception:
            raise AdmissionDenied('SQL_OPERATION_UNCERTAIN_DO_NOT_RETRY') from None
        self._lease._check()
        return result


class _Connection:
    def __init__(self, raw, authorize, catalog_current, started, seconds, clock):
        self._raw, self._authorize = raw, authorize
        self._catalog_current = catalog_current
        self._deadline, self._clock = started+seconds, clock
        self._last = started
        self._thread, self._active = threading.get_ident(), True

    def _check(self):
        if not self._active or self._thread != threading.get_ident():
            raise AdmissionDenied('SQL_LEASE_UNAVAILABLE')
        now=_now(self._clock)
        if now < self._last or now >= self._deadline:
            raise AdmissionDenied('SQL_LEASE_UNAVAILABLE')
        self._last=now
        # A provider must deny by raising, never return an approving boolean.
        if self._authorize() is not None:
            raise AdmissionDenied('SQL_LEASE_UNAVAILABLE')
        if self._catalog_current(self._raw) is not None:
            raise AdmissionDenied('SQL_CATALOG_CURRENTNESS_REQUIRED')
        if self._authorize() is not None:
            raise AdmissionDenied('SQL_LEASE_UNAVAILABLE')
        # Provider work may cross the deadline; never reach SQL/COMMIT merely
        # because the lease was current before authorization began.
        now=_now(self._clock)
        if (not self._active or self._thread != threading.get_ident()
                or now < self._last or now >= self._deadline):
            raise AdmissionDenied('SQL_LEASE_UNAVAILABLE')
        self._last=now

    @property
    def info(self):
        self._check()
        return _Info(_transaction_status(self._raw))

    def execute(self, *args, **kwargs):
        self._check()
        try:
            cursor = self._raw.execute(*args, **kwargs)
        except Exception:
            raise AdmissionDenied('SQL_OPERATION_UNCERTAIN_DO_NOT_RETRY') from None
        self._check()
        return _Cursor(self, cursor)

    @contextmanager
    def transaction(self):
        self._check()
        if _transaction_status(self._raw) != 0:
            raise AdmissionDenied('IDLE_SQL_TRANSACTION_REQUIRED')
        # No transaction object escapes; exceptions trigger driver rollback.
        try:
            with self._raw.transaction():
                self._check()
                yield
                self._check()
        except AdmissionDenied:
            raise
        except Exception:
            raise AdmissionDenied('SQL_OPERATION_UNCERTAIN_DO_NOT_RETRY') from None
        # A denied/lost post-commit check must not be retried by the caller.
        self._check()


class I_MortalRetirementSqlAdmission:
    """One admission instance per protected worker, not per incoming request.

    connect must return a newly owned connection with a bounded connect timeout.
    verify_transport checks TLS identity before any SQL is sent. After bounded
    SQL timeouts are set, accept_connection checks direct login/schema on THAT
    connection, before this class assumes the fixed runtime role.
    authorize checks current attestation/channel/root policy and denies by raising.
    Supplying callbacks is not evidence that their implementations are trusted.
    """
    __slots__ = ("_connect", "_accept", "_authorize", "_transport", "_limits",
                 "_catalog", "_catalog_current", "_clock", "_slots", "_waiters", "_lock", "_active", "_closed", "_sealed")

    def __setattr__(self, name, value):
        if getattr(self, "_sealed", False):
            raise AdmissionDenied("I_MORTAL_IMMUTABLE_RETIREMENT_SQL_ADMISSION")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AdmissionDenied("I_MORTAL_IMMUTABLE_RETIREMENT_SQL_ADMISSION")

    def __init__(self, *, connect, verify_transport, accept_connection, accept_catalog, require_catalog_current, authorize, limits, clock):
        if getattr(self, "_sealed", False):
            raise AdmissionDenied("I_MORTAL_IMMUTABLE_RETIREMENT_SQL_ADMISSION")
        if type(limits) is not Limits:
            raise ValueError('EXPLICIT_SQL_ADMISSION_LIMITS_REQUIRED')
        limits.validate()
        if not all(callable(x) for x in (connect, verify_transport, accept_connection, accept_catalog, require_catalog_current, authorize, clock)):
            raise ValueError('EXPLICIT_SQL_ADMISSION_PROVIDERS_REQUIRED')
        self._connect, self._accept, self._authorize = connect, accept_connection, authorize
        self._transport = verify_transport
        self._catalog = accept_catalog
        self._catalog_current = require_catalog_current
        self._limits, self._clock = limits, clock
        self._slots = threading.BoundedSemaphore(limits.maximum_connections)
        self._waiters = threading.BoundedSemaphore(limits.maximum_waiters)
        self._lock = threading.Lock()
        self._active = {}
        self._closed = False
        self._sealed = True

    def _authorize_current(self):
        with self._lock:
            if self._closed:
                raise AdmissionDenied('SQL_ADMISSION_UNAVAILABLE')
        try:
            accepted = self._authorize() is None
        except Exception:
            accepted = False
        if not accepted:
            raise AdmissionDenied('SQL_ADMISSION_UNAVAILABLE')
        with self._lock:
            if self._closed:
                raise AdmissionDenied('SQL_ADMISSION_UNAVAILABLE')

    def close(self):
        # Revoke future/checkpointed operations; do not race a driver's in-flight
        # commit with a forced close. Active contexts still own their cleanup.
        with self._lock:
            object.__setattr__(self, "_closed", True)

    @contextmanager
    def lease(self):
        # Whole budget includes queue/connect/TLS/identity/catalog latency.
        started = last = _now(self._clock)
        def tick():
            nonlocal last
            now = _now(self._clock)
            if now < last or now >= started + self._limits.lease_seconds:
                raise AdmissionDenied('SQL_LEASE_UNAVAILABLE')
            last = now
        def current():
            tick()
            self._authorize_current()
            tick()
        current()
        if not self._waiters.acquire(blocking=False):
            raise AdmissionDenied('SQL_ADMISSION_QUEUE_EXHAUSTED')
        try:
            admitted = self._slots.acquire(timeout=self._limits.wait_seconds)
        finally:
            self._waiters.release()
        if not admitted:
            raise AdmissionDenied('SQL_ADMISSION_CAPACITY_EXHAUSTED')
        raw = proxy = None
        claimed = yielded = False
        try:
            current()
            raw = self._connect()
            with self._lock:
                # A broken provider must not let cleanup close another lease's
                # live connection. Keep strong references until owned cleanup.
                if id(raw) in self._active:
                    raise AdmissionDenied('SQL_CONNECTION_ALREADY_LEASED')
                self._active[id(raw)] = raw
                claimed = True
            current()
            if raw.closed or raw.autocommit is not True or _transaction_status(raw) != 0:
                raise AdmissionDenied('IDLE_AUTOCOMMIT_SQL_CONNECTION_REQUIRED')
            if self._transport(raw) is not None:
                raise AdmissionDenied('SQL_TRANSPORT_ACCEPTANCE_REQUIRED')
            current()
            if raw.closed or raw.autocommit is not True or _transaction_status(raw) != 0:
                raise AdmissionDenied('IDLE_AUTOCOMMIT_SQL_CONNECTION_REQUIRED')
            for name, value in (('statement_timeout', self._limits.statement_ms),
                                ('lock_timeout', self._limits.lock_ms),
                                ('idle_in_transaction_session_timeout', self._limits.idle_transaction_ms)):
                raw.execute('SELECT pg_catalog.set_config(%s,%s,false)', (name, str(value)))
            if self._accept(raw) is not None:
                raise AdmissionDenied('SQL_CONNECTION_ACCEPTANCE_REQUIRED')
            current()
            if raw.closed or raw.autocommit is not True or _transaction_status(raw) != 0:
                raise AdmissionDenied('IDLE_AUTOCOMMIT_SQL_CONNECTION_REQUIRED')
            if self._catalog(raw) is not None:
                raise AdmissionDenied('SQL_CATALOG_ACCEPTANCE_REQUIRED')
            current()
            if raw.closed or raw.autocommit is not True or _transaction_status(raw) != 0:
                raise AdmissionDenied('IDLE_AUTOCOMMIT_SQL_CONNECTION_REQUIRED')
            raw.execute('SET ROLE i_mortal_retirement_runtime')
            current()
            proxy = _Connection(raw, current, self._catalog_current,
                                started, self._limits.lease_seconds, self._clock)
            proxy._check()
            yielded = True
            yield proxy
            proxy._check()
            if _transaction_status(raw) != 0:
                raise AdmissionDenied('SQL_LEASE_UNFINISHED_TRANSACTION')
        except AdmissionDenied:
            raise
        except Exception:
            if yielded:
                raise
            raise AdmissionDenied('SQL_ADMISSION_UNAVAILABLE') from None
        finally:
            if proxy is not None:
                proxy._active = False
            try:
                if claimed:
                    try:
                        raw.close()
                    except Exception:
                        # Stop admission while an owned connection may live.
                        self.close()
                        raise AdmissionDenied('SQL_CONNECTION_CLOSE_FAILED') from None
                    finally:
                        with self._lock:
                            self._active.pop(id(raw), None)
            finally:
                self._slots.release()
