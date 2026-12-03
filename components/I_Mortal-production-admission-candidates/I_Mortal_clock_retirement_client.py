"""I_Mortal unselected protected caller; no channel implementation or credentials."""
import hashlib
import threading
from I_Mortal_clock_retirement_wire import (
    encode_retirement_request, validate_retirement_request, validate_retirement_reply)

_ERROR = "I_MORTAL_CLOCK_RETIREMENT_CLIENT_DENIED_OR_UNCERTAIN"
_PURPOSE = "imortal-clock-retirement-v1"


class I_MortalClockRetirementClient:
    __slots__ = ("_wire", "_command", "_reason", "_binding", "_current", "_exchange",
                 "_seconds", "_tick", "_escalate", "_maximum_ms", "_thread",
                 "_lock", "_attempted", "_retired")

    def __setattr__(self, name, value):
        raise ValueError(_ERROR)

    def __delattr__(self, name):
        raise ValueError(_ERROR)

    def __init__(self, *, command, reason, binding, require_enrolled_current,
                 exchange_enrolled_once, trusted_epoch_seconds,
                 trusted_monotonic_ms, escalate_uncertain, maximum_ms):
        if any(hasattr(self, name) for name in self.__slots__):
            raise ValueError(_ERROR)
        try:
            wire = encode_retirement_request(command, reason, binding)
            ports = (require_enrolled_current, exchange_enrolled_once,
                     trusted_epoch_seconds, trusted_monotonic_ms, escalate_uncertain)
            if (type(maximum_ms) is not int or not 1 <= maximum_ms < 15000
                    or not all(callable(port) for port in ports)):
                raise ValueError(_ERROR)
            for name, value in (
                ("_wire", wire), ("_command", tuple(command.items())),
                ("_reason", reason), ("_binding", tuple(binding.items())),
                ("_current", require_enrolled_current), ("_exchange", exchange_enrolled_once),
                ("_seconds", trusted_epoch_seconds), ("_tick", trusted_monotonic_ms),
                ("_escalate", escalate_uncertain), ("_maximum_ms", maximum_ms),
                ("_thread", threading.get_ident()), ("_lock", threading.Lock()),
                ("_attempted", False), ("_retired", threading.Event())):
                object.__setattr__(self, name, value)
        except Exception:
            raise ValueError(_ERROR) from None

    def retire(self):
        if threading.get_ident() != self._thread or not self._lock.acquire(False):
            raise ValueError(_ERROR)
        attempted = False
        try:
            if self._attempted or self._retired.is_set():
                raise ValueError(_ERROR)
            object.__setattr__(self, "_attempted", True)
            attempted = True
            command, binding = dict(self._command), dict(self._binding)
            started = last = self._tick()
            last_epoch = None
            if type(started) is not int or not 0 <= started < 2**63:
                raise ValueError(_ERROR)

            def alive():
                nonlocal last, last_epoch
                def tick():
                    nonlocal last
                    now = self._tick()
                    if (type(now) is not int or not last <= now < 2**63
                            or now - started >= self._maximum_ms or self._retired.is_set()):
                        raise ValueError(_ERROR)
                    last = now
                tick()
                epoch = self._seconds()
                if type(epoch) is not int or (last_epoch is not None and epoch < last_epoch):
                    raise ValueError(_ERROR)
                validate_retirement_request(self._wire, expected_command=command,
                    expected_reason=self._reason, expected_binding=binding, trusted_now=epoch)
                tick()
                last_epoch = epoch
                return epoch

            def guard():
                alive()
                # ABI completion is not proof of native enrollment/authentication.
                if self._current(_PURPOSE, self._wire) is not None:
                    raise ValueError(_ERROR)
                return alive()

            guard()
            reply = self._exchange(_PURPOSE, self._wire)
            # Reject mutable/oversized replies before invoking any parsing hook.
            if type(reply) is not bytes or not 0 < len(reply) <= 2048:
                raise ValueError(_ERROR)
            epoch = guard()
            stored = validate_retirement_reply(self._wire, reply,
                expected_binding=binding, trusted_now=epoch)
            guard()
            return stored
        except Exception:
            if attempted:
                self._retired.set()
                try:
                    self._escalate(hashlib.sha256(self._wire).digest())
                except Exception:
                    pass
            raise ValueError(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
