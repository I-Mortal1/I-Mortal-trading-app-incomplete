"""I_Mortal unselected pending/witness/final composition; never authority."""
import threading
from I_Mortal_clock_request_binding import reservation_parameters
from I_Mortal_clock_checkpoint_transition import _checkpoint
from I_Mortal_clock_pending_binding import (
    pending_parameters, event_readback_parameters, validate_event_readback)

_ERROR = "I_MORTAL_CLOCK_PENDING_SQL_DENIED_OR_UNCERTAIN"
_FIELDS = ("authority_namespace", "server_key_digest", "nonce_digest",
           "reservation_digest", "request_digest", "context_digest")


class I_MortalClockPendingSqlAdapter:
    __slots__ = ("_values", "_phase", "_before", "_lease", "_witness",
                 "_current", "_clock", "_quarantine", "_maximum_ms",
                 "_thread", "_attempted", "_retired", "_lock")

    def __setattr__(self, name, value):
        raise ValueError(_ERROR)

    def __delattr__(self, name):
        raise ValueError(_ERROR)

    def __init__(self, *, command, phase, expected_checkpoint, admitted_lease,
                 advance_and_require_witness_readback, require_current,
                 trusted_monotonic_ms, quarantine_request, maximum_ms):
        if any(hasattr(self, name) for name in self.__slots__):
            raise ValueError(_ERROR)
        try:
            pending_parameters(command, phase, expected_checkpoint)
            _, values = reservation_parameters(command)
            before = _checkpoint(expected_checkpoint)
            ports = (admitted_lease, advance_and_require_witness_readback,
                     require_current, trusted_monotonic_ms, quarantine_request)
            if (type(maximum_ms) is not int or not 1 <= maximum_ms < 15000
                    or not all(callable(port) for port in ports)):
                raise ValueError(_ERROR)
            for name, value in (
                ("_values", values), ("_phase", phase), ("_before", before),
                ("_lease", admitted_lease),
                ("_witness", advance_and_require_witness_readback),
                ("_current", require_current), ("_clock", trusted_monotonic_ms),
                ("_quarantine", quarantine_request), ("_maximum_ms", maximum_ms),
                ("_thread", threading.get_ident()), ("_attempted", False),
                ("_retired", threading.Event()), ("_lock", threading.Lock())):
                object.__setattr__(self, name, value)
        except Exception:
            raise ValueError(_ERROR) from None

    def complete(self):
        if threading.get_ident() != self._thread or not self._lock.acquire(False):
            raise ValueError(_ERROR)
        attempted = False
        transition = None
        try:
            if self._attempted or self._retired.is_set():
                raise ValueError(_ERROR)
            object.__setattr__(self, "_attempted", True)
            attempted = True
            command = dict(zip(_FIELDS, (v.hex() for v in self._values[:6])))
            command["writer_generation"] = self._values[6]
            checkpoint = {"sequence": self._before[0], "head": self._before[1].hex()}
            query, params = pending_parameters(command, self._phase, checkpoint)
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
                # ABI completion only. Real port authentication belongs to the
                # independently admitted native factory, not this return value.
                if self._current() is not None:
                    raise ValueError(_ERROR)
                tick()

            def idle(connection):
                status = connection.info.transaction_status
                guard()
                if type(status) is not int or status != 0:
                    raise ValueError(_ERROR)

            def single(cursor, length):
                guard()
                row = cursor.fetchone()
                guard()
                if type(row) is not tuple or len(row) != length:
                    raise ValueError(_ERROR)
                extra = cursor.fetchone()
                guard()
                if extra is not None:
                    raise ValueError(_ERROR)
                return row

            guard()
            committed = pending_read = False
            with self._lease() as connection:
                guard()
                idle(connection)
                with connection.transaction():
                    guard()
                    applied = single(connection.execute(query, params), 9)
                    # This constructed tuple checks structure before commit;
                    # it is never substituted for actual stored readback.
                    echo = (self._values + (applied[7], applied[8])
                            + applied[:7] + (False,))
                    transition = validate_event_readback(
                        command, self._phase, checkpoint, echo, "pending")
                    guard()
                    committed = True
                guard()
                if not committed or transition is None:
                    raise ValueError(_ERROR)
                idle(connection)
                read_query, read_params = event_readback_parameters(
                    command, self._phase, transition[-1], "pending")
                guard()
                stored = single(connection.execute(read_query, read_params), 17)
                if validate_event_readback(command, self._phase, checkpoint,
                                           stored, "pending") != transition:
                    raise ValueError(_ERROR)
                guard()
                idle(connection)
                pending_read = True
            guard()
            if not committed or not pending_read or transition is None:
                raise ValueError(_ERROR)

            # No SQL lease is held while the independent witness acts. None
            # denotes completed protected ABI work, not a Boolean trust claim.
            if self._witness(transition) is not None:
                raise ValueError(_ERROR)
            guard()

            confirmed_read = False
            with self._lease() as connection:
                guard()
                idle(connection)
                read_query, read_params = event_readback_parameters(
                    command, self._phase, transition[-1], "confirmed")
                guard()
                stored = single(connection.execute(read_query, read_params), 17)
                if validate_event_readback(command, self._phase, checkpoint,
                                           stored, "confirmed") != transition:
                    raise ValueError(_ERROR)
                guard()
                idle(connection)
                confirmed_read = True
            guard()
            if not confirmed_read:
                raise ValueError(_ERROR)
            return transition
        except Exception:
            if attempted:
                self._retired.set()
                try:
                    self._quarantine((self._values, self._phase,
                                      self._before, transition))
                except Exception:
                    pass  # Uncertain quarantine never permits a retry.
            raise ValueError(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
