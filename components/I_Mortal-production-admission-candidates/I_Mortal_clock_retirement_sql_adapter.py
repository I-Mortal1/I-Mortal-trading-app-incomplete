"""I_Mortal unselected guardian SQL composition; no connector or authority."""
import threading
from I_Mortal_clock_retirement_binding import (
    retirement_parameters, retirement_readback_parameters, validate_retirement)

_ERROR = "I_MORTAL_CLOCK_RETIREMENT_SQL_DENIED_OR_UNCERTAIN"
_FIELDS = ("authority_namespace", "server_key_digest", "nonce_digest",
           "reservation_digest", "request_digest", "context_digest")


class I_MortalClockRetirementSqlAdapter:
    __slots__ = ("_values", "_lease", "_current", "_clock", "_escalate",
                 "_maximum_ms", "_thread", "_attempted", "_retired", "_lock")

    def __setattr__(self, name, value):
        raise ValueError(_ERROR)

    def __delattr__(self, name):
        raise ValueError(_ERROR)

    def __init__(self, *, command, reason, admitted_guardian_lease,
                 require_guardian_current, trusted_monotonic_ms,
                 escalate_uncertain_retirement, maximum_ms):
        if any(hasattr(self, name) for name in self.__slots__):
            raise ValueError(_ERROR)
        try:
            _, values = retirement_parameters(command, reason)
            ports = (admitted_guardian_lease, require_guardian_current,
                     trusted_monotonic_ms, escalate_uncertain_retirement)
            if (type(maximum_ms) is not int or not 1 <= maximum_ms < 15000
                    or not all(callable(port) for port in ports)):
                raise ValueError(_ERROR)
            for name, value in (
                ("_values", values), ("_lease", admitted_guardian_lease),
                ("_current", require_guardian_current), ("_clock", trusted_monotonic_ms),
                ("_escalate", escalate_uncertain_retirement),
                ("_maximum_ms", maximum_ms), ("_thread", threading.get_ident()),
                ("_attempted", False), ("_retired", threading.Event()),
                ("_lock", threading.Lock())):
                object.__setattr__(self, name, value)
        except Exception:
            raise ValueError(_ERROR) from None

    def retire(self):
        # Standalone guardian operation: no frame authority is inferred here.
        return self._retire(None)

    def retire_for_frame(self, require_frame_current):
        # The enrolled receiver supplies its exact immutable request guard.
        if not callable(require_frame_current):
            raise ValueError(_ERROR)
        return self._retire(require_frame_current)

    def _retire(self, require_frame_current):
        if threading.get_ident() != self._thread or not self._lock.acquire(False):
            raise ValueError(_ERROR)
        attempted = False
        try:
            if self._attempted or self._retired.is_set():
                raise ValueError(_ERROR)
            object.__setattr__(self, "_attempted", True)
            attempted = True
            command = dict(zip(_FIELDS, (v.hex() for v in self._values[:6])))
            command["writer_generation"] = self._values[6]
            reason = self._values[7]
            query, params = retirement_parameters(command, reason)
            read_query, read_params = retirement_readback_parameters(command, reason)
            started = last = self._clock()
            if type(started) is not int or not 0 <= started < 2**63:
                raise ValueError(_ERROR)

            def guard():
                nonlocal last
                def tick():
                    nonlocal last
                    now = self._clock()
                    if (type(now) is not int or not last <= now < 2**63
                            or now - started >= self._maximum_ms
                            or self._retired.is_set()):
                        raise ValueError(_ERROR)
                    last = now
                tick()
                if require_frame_current is not None:
                    if require_frame_current() is not None:
                        raise ValueError(_ERROR)
                    tick()
                # Completion ABI only: real guardian provenance is independently
                # verified by the protected native factory, not a return value.
                if self._current() is not None:
                    raise ValueError(_ERROR)
                tick()
                if require_frame_current is not None:
                    if require_frame_current() is not None:
                        raise ValueError(_ERROR)
                    tick()

            def idle(connection):
                status = connection.info.transaction_status
                guard()
                if type(status) is not int or status != 0:
                    raise ValueError(_ERROR)

            def single(cursor, width):
                guard()
                row = cursor.fetchone()
                guard()
                if type(row) is not tuple or len(row) != width:
                    raise ValueError(_ERROR)
                extra = cursor.fetchone()
                guard()
                if extra is not None:
                    raise ValueError(_ERROR)
                return row

            guard()
            committed = readback = False
            transition = verified = None
            with self._lease() as connection:
                guard()
                idle(connection)
                with connection.transaction():
                    guard()
                    transition = single(connection.execute(query, params), 1)
                    # Precommit structure only, never independent stored proof.
                    validate_retirement(command, reason, transition,
                                        self._values + transition)
                    guard()
                    committed = True
                guard()
                if not committed or transition is None:
                    raise ValueError(_ERROR)
                idle(connection)
                stored = single(connection.execute(read_query, read_params), 9)
                verified = validate_retirement(command, reason, transition, stored)
                guard()
                idle(connection)
                readback = True
            guard()
            if not readback or verified is None:
                raise ValueError(_ERROR)
            return verified
        except Exception:
            if attempted:
                self._retired.set()
                try:
                    self._escalate(self._values)
                except Exception:
                    pass  # Unconfirmed escalation remains DENY, never success.
            raise ValueError(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
