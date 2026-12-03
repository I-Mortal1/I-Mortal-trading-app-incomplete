"""I_Mortal unselected one-attempt SQL composition; no connector or authority."""
import threading
from I_Mortal_clock_request_binding import (
    reservation_parameters, consumption_parameters, readback_parameters,
    validate_reserved, validate_consumed)

_ERROR = "I_MORTAL_CLOCK_SQL_DENIED_OR_UNCERTAIN"
_FIELDS = ("authority_namespace", "server_key_digest", "nonce_digest",
           "reservation_digest", "request_digest", "context_digest")


class I_MortalClockRequestSqlAdapter:
    __slots__ = ("_lease", "_values", "_quarantine", "_current", "_clock",
                 "_maximum_ms", "_thread", "_attempted", "_retired", "_lock")

    def __setattr__(self, name, value):
        raise ValueError(_ERROR)

    def __delattr__(self, name):
        raise ValueError(_ERROR)

    def __init__(self, *, command, admitted_lease, quarantine_request,
                 require_current, trusted_monotonic_ms, maximum_ms):
        if any(hasattr(self, name) for name in self.__slots__):
            raise ValueError(_ERROR)
        try:
            _, values = reservation_parameters(command)
            if (type(maximum_ms) is not int or not 1 <= maximum_ms < 15000
                    or not all(callable(port) for port in
                               (admitted_lease, quarantine_request,
                                require_current, trusted_monotonic_ms))):
                raise ValueError(_ERROR)
            for name, value in (
                ("_lease", admitted_lease), ("_values", values),
                ("_quarantine", quarantine_request), ("_current", require_current),
                ("_clock", trusted_monotonic_ms), ("_maximum_ms", maximum_ms),
                ("_thread", threading.get_ident()), ("_attempted", False),
                ("_retired", threading.Event()), ("_lock", threading.Lock())):
                object.__setattr__(self, name, value)
        except Exception:
            raise ValueError(_ERROR) from None

    def reserve(self):
        return self._run(False, None)

    def consume(self, expected_reserve_head):
        return self._run(True, expected_reserve_head)

    def _run(self, consuming, expected):
        if threading.get_ident() != self._thread or not self._lock.acquire(False):
            raise ValueError(_ERROR)
        admitted_attempt = False
        try:
            if self._attempted or self._retired.is_set():
                raise ValueError(_ERROR)
            object.__setattr__(self, "_attempted", True)
            admitted_attempt = True
            command = dict(zip(_FIELDS, (v.hex() for v in self._values[:6])))
            command["writer_generation"] = self._values[6]
            query, params = (consumption_parameters(command, expected) if consuming
                             else reservation_parameters(command))
            read_query, read_params = readback_parameters(command)
            started = last = self._clock()
            if type(started) is not int or not 0 <= started < 2**63:
                raise ValueError(_ERROR)

            def tick():
                nonlocal last
                now = self._clock()
                if (type(now) is not int or not last <= now < 2**63
                        or now - started >= self._maximum_ms or self._retired.is_set()):
                    raise ValueError(_ERROR)
                last = now

            def guard():
                tick()
                # ABI completion only. The actual factory must authenticate the
                # authority/port; None is not caller-provided proof of trust.
                if self._current() is not None:
                    raise ValueError(_ERROR)
                tick()

            def single(cursor, length):
                row = cursor.fetchone()
                guard()
                if type(row) is not tuple or len(row) != length:
                    raise ValueError(_ERROR)
                extra = cursor.fetchone()
                guard()
                if extra is not None:
                    raise ValueError(_ERROR)
                return row

            def idle(connection):
                status = connection.info.transaction_status
                guard()
                if type(status) is not int or status != 0:
                    raise ValueError(_ERROR)

            guard()
            verified = transition = None
            transaction_completed = readback_completed = False
            with self._lease() as connection:
                guard()
                idle(connection)
                with connection.transaction():
                    guard()
                    cursor = connection.execute(query, params)
                    guard()
                    transition = single(cursor, 2)
                    echo = self._values + transition
                    # Precommit structure only; this echo is never readback proof.
                    if consuming:
                        validate_consumed(command, expected, transition, echo)
                    else:
                        validate_reserved(command, transition, echo)
                    guard()
                    transaction_completed = True
                # Context-manager exit must confirm commit; no result is released
                # on an exception, suppressed failure or non-idle driver state.
                guard()
                if transition is None or not transaction_completed:
                    raise ValueError(_ERROR)
                idle(connection)
                cursor = connection.execute(read_query, read_params)
                guard()
                stored = single(cursor, 9)
                verified = (validate_consumed(command, expected, transition, stored)
                            if consuming else validate_reserved(command, transition, stored))
                guard()
                idle(connection)
                readback_completed = True
            # Lease exit/close must also finish before returning consistency data.
            guard()
            if verified is None or not readback_completed:
                raise ValueError(_ERROR)
            return verified
        except Exception:
            if admitted_attempt:
                self._retired.set()
                try:
                    self._quarantine(self._values)
                except Exception:
                    # Unconfirmed quarantine is still failure, never permission
                    # to retry. A guardian must reconcile it outside this process.
                    pass
            raise ValueError(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
