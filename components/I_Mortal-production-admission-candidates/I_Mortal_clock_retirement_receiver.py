"""I_Mortal unselected guardian-side dispatcher; no network or native admission."""
import hashlib
import threading
from I_Mortal_clock_retirement_binding import retirement_parameters
from I_Mortal_clock_retirement_sql_adapter import I_MortalClockRetirementSqlAdapter
from I_Mortal_clock_retirement_wire import (
    encode_retirement_request, validate_retirement_request, encode_retirement_reply)

_ERROR = "I_MORTAL_CLOCK_RETIREMENT_RECEIVER_DENIED_OR_UNCERTAIN"
_PURPOSE = "imortal-clock-retirement-v1"
_FIELDS = ("authority_namespace", "server_key_digest", "nonce_digest",
           "reservation_digest", "request_digest", "context_digest")
_BINDING = ("channel_binding_digest", "authority_epoch", "nonce", "issued_at", "expires_at")


class I_MortalClockRetirementReceiver:
    __slots__ = ("_wire", "_values", "_binding", "_factory", "_current", "_seconds",
                 "_tick", "_maximum_ms", "_escalate", "_thread", "_lock",
                 "_attempted", "_retired")

    def __setattr__(self, name, value):
        raise ValueError(_ERROR)

    def __delattr__(self, name):
        raise ValueError(_ERROR)

    def __init__(self, *, command, reason, binding, admitted_guardian_factory,
                 require_enrolled_current, trusted_epoch_seconds,
                 trusted_monotonic_ms, escalate_uncertain, maximum_ms):
        if any(hasattr(self, name) for name in self.__slots__):
            raise ValueError(_ERROR)
        try:
            wire = encode_retirement_request(command, reason, binding)
            _, values = retirement_parameters(command, reason)
            ports = (admitted_guardian_factory, require_enrolled_current,
                     trusted_epoch_seconds, trusted_monotonic_ms, escalate_uncertain)
            if (type(maximum_ms) is not int or not 1 <= maximum_ms < 15000
                    or not all(callable(port) for port in ports)):
                raise ValueError(_ERROR)
            for name, value in (
                ("_wire", wire), ("_values", values),
                ("_binding", tuple(binding[key] for key in _BINDING)),
                ("_factory", admitted_guardian_factory), ("_current", require_enrolled_current),
                ("_seconds", trusted_epoch_seconds), ("_tick", trusted_monotonic_ms),
                ("_maximum_ms", maximum_ms), ("_escalate", escalate_uncertain),
                ("_thread", threading.get_ident()), ("_lock", threading.Lock()),
                ("_attempted", False), ("_retired", threading.Event())):
                object.__setattr__(self, name, value)
        except Exception:
            raise ValueError(_ERROR) from None

    def dispatch(self, exact_request):
        return self._dispatch(exact_request, None)

    def dispatch_for_channel(self, exact_request, require_channel_current):
        if not callable(require_channel_current):
            raise ValueError(_ERROR)
        return self._dispatch(exact_request, require_channel_current)

    def _dispatch(self, exact_request, require_channel_current):
        # Bad frames never consume the admitted request or invoke any port.
        if type(exact_request) is not bytes or exact_request != self._wire:
            raise ValueError(_ERROR)
        if threading.get_ident() != self._thread or not self._lock.acquire(False):
            raise ValueError(_ERROR)
        attempted = False
        selected = None
        try:
            if self._attempted or self._retired.is_set():
                raise ValueError(_ERROR)
            object.__setattr__(self, "_attempted", True)
            attempted = True
            command = dict(zip(_FIELDS, (v.hex() for v in self._values[:6])))
            command["writer_generation"] = self._values[6]
            reason = self._values[7]
            binding = dict(zip(_BINDING, self._binding))
            started = last = self._tick()
            last_epoch = None
            if type(started) is not int or not 0 <= started < 2**63:
                raise ValueError(_ERROR)

            def alive():
                nonlocal last, last_epoch
                now = self._tick()
                if (type(now) is not int or not last <= now < 2**63
                        or now - started >= self._maximum_ms or self._retired.is_set()):
                    raise ValueError(_ERROR)
                last = now
                epoch = self._seconds()
                if (type(epoch) is not int or (last_epoch is not None and epoch < last_epoch)):
                    raise ValueError(_ERROR)
                validate_retirement_request(self._wire, expected_command=command,
                    expected_reason=reason, expected_binding=binding, trusted_now=epoch)
                finished = self._tick()
                if (type(finished) is not int or not last <= finished < 2**63
                        or finished - started >= self._maximum_ms or self._retired.is_set()):
                    raise ValueError(_ERROR)
                last = finished
                last_epoch = epoch
                return epoch

            def guard():
                alive()
                if require_channel_current is not None:
                    if require_channel_current() is not None:
                        raise ValueError(_ERROR)
                    alive()
                # ABI completion only, never proof of peer identity/admission.
                if self._current(_PURPOSE, self._wire) is not None:
                    raise ValueError(_ERROR)
                epoch = alive()
                if require_channel_current is not None:
                    if require_channel_current() is not None:
                        raise ValueError(_ERROR)
                    epoch = alive()
                return epoch

            guard()
            candidate = self._factory(self._values)
            if type(candidate) is not I_MortalClockRetirementSqlAdapter:
                raise ValueError(_ERROR)
            values = candidate._values
            if (type(values) is not tuple or len(values) != 8
                    or any(type(v) is not bytes for v in values[:6])
                    or type(values[6]) is not int or type(values[7]) is not int
                    or values != self._values):
                raise ValueError(_ERROR)
            # Capture only an exact-scope adapter before rechecking latency.
            # A failed post-factory guard must retire this returned attempt.
            selected = candidate
            guard()
            def require_exact_frame_current():
                guard()
                return None

            stored = selected.retire_for_frame(require_exact_frame_current)
            epoch = guard()
            reply = encode_retirement_reply(self._wire, stored,
                expected_binding=binding, trusted_now=epoch)
            guard()
            return reply
        except Exception:
            if attempted:
                self._retired.set()
                if selected is not None:
                    selected.retire_uncertain()
                try:
                    self._escalate((hashlib.sha256(self._wire).digest(), self._values))
                except Exception:
                    pass
            raise ValueError(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
