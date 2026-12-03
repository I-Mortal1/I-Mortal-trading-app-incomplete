"""I_Mortal unselected outer receiver; no listener or enrolled native factory."""
import hashlib
import threading
from I_Mortal_clock_retirement_receiver import I_MortalClockRetirementReceiver
from I_Mortal_clock_retirement_wire import encode_retirement_request
from I_Mortal_clock_retirement_channel_wire import encode_channel_request, validate_channel_request, encode_channel_reply

_ERROR = "I_MORTAL_CLOCK_RETIREMENT_CHANNEL_RECEIVER_DENIED_OR_UNCERTAIN"
_PURPOSE = "imortal-clock-retirement-v1"


class I_MortalClockRetirementChannelReceiver:
    __slots__ = ("_receiver", "_inner", "_outer", "_admission", "_current", "_seconds",
                 "_tick", "_escalate", "_maximum_ms", "_thread", "_lock", "_retired", "_attempted")

    def __setattr__(self, name, value):
        raise ValueError(_ERROR)

    def __delattr__(self, name):
        raise ValueError(_ERROR)

    def __init__(self, *, command, reason, binding, admission_scope, admitted_receiver,
                 require_outer_current, trusted_epoch_seconds, trusted_monotonic_ms,
                 escalate_uncertain, maximum_ms):
        if any(hasattr(self, name) for name in self.__slots__):
            raise ValueError(_ERROR)
        try:
            inner = encode_retirement_request(command, reason, binding)
            outer = encode_channel_request(inner, admission_scope=admission_scope,
                expected_command=command, expected_reason=reason,
                expected_binding=binding, trusted_now=binding["issued_at"])
            if (type(admitted_receiver) is not I_MortalClockRetirementReceiver
                    or admitted_receiver._wire != inner
                    or admitted_receiver._thread != threading.get_ident()
                    or type(maximum_ms) is not int or not 1 <= maximum_ms < 15000
                    or not all(callable(port) for port in (require_outer_current,
                        trusted_epoch_seconds, trusted_monotonic_ms, escalate_uncertain))):
                raise ValueError(_ERROR)
            admission = (tuple(command.items()), reason, tuple(binding.items()), tuple(admission_scope.items()))
            for name, value in (("_receiver", admitted_receiver), ("_inner", inner),
                    ("_outer", outer), ("_admission", admission), ("_current", require_outer_current),
                    ("_seconds", trusted_epoch_seconds), ("_tick", trusted_monotonic_ms),
                    ("_escalate", escalate_uncertain), ("_maximum_ms", maximum_ms),
                    ("_thread", threading.get_ident()), ("_lock", threading.Lock()),
                    ("_retired", threading.Event()), ("_attempted", False)):
                object.__setattr__(self, name, value)
        except Exception:
            raise ValueError(_ERROR) from None

    def dispatch(self, envelope):
        # Invalid/unrelated frames must not retire the independently admitted peer.
        if type(envelope) is not bytes or envelope != self._outer:
            raise ValueError(_ERROR)
        if threading.get_ident() != self._thread or not self._lock.acquire(False):
            raise ValueError(_ERROR)
        invoked = False
        try:
            if self._retired.is_set() or self._attempted:
                raise ValueError(_ERROR)
            object.__setattr__(self, "_attempted", True)
            invoked = True
            started = last = self._tick()
            last_epoch = None
            if type(started) is not int or not 0 <= started < 2**63:
                raise ValueError(_ERROR)
            command, reason, binding, scope = self._admission
            def admission(epoch):
                return dict(expected_command=dict(command), expected_reason=reason,
                    expected_binding=dict(binding), admission_scope=dict(scope), trusted_now=epoch)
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
                validate_channel_request(self._outer, expected_inner_request=self._inner, **admission(epoch))
                tick()
                last_epoch = epoch
                return epoch
            def current():
                alive()
                # Must authenticate outer account-to-inner scope mapping at the
                # native action boundary; None alone is not an authority proof.
                if self._current(_PURPOSE, self._outer) is not None:
                    raise ValueError(_ERROR)
                alive()
                return None
            current()
            inner_reply = self._receiver.dispatch_for_channel(self._inner, current)
            current()
            reply = encode_channel_reply(self._outer, inner_reply,
                expected_inner_request=self._inner, **admission(alive()))
            current()
            return reply
        except Exception:
            if invoked:
                self._retired.set()
                self._receiver.retire_uncertain()
                try:
                    self._escalate(hashlib.sha256(self._outer).digest())
                except Exception:
                    pass
            raise ValueError(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
        self._receiver.retire_uncertain()
