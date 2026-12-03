"""I_Mortal unselected private profile fence; NOT authority or TLS transport."""
import threading
import time
from imortal_custody.common import CustodyDenied, canonical, snapshot_public_json
from I_Mortal_enrollment_tls_profile import review_transport_profile

_ERROR = "I_MORTAL_ENROLLMENT_PROFILE_UNAVAILABLE_OR_UNCERTAIN"


class I_MortalEnrollmentProfileFence:
    __slots__ = ("_profile", "_pins", "_clock", "_monotonic", "_authorize", "_lock", "_retired")

    def __setattr__(self, name, value):
        raise CustodyDenied(_ERROR)

    def __delattr__(self, name):
        raise CustodyDenied(_ERROR)

    def __init__(self, *, profile, independently_admitted_pins, clock,
                 authorize_current, monotonic_ns=time.monotonic_ns):
        if any(hasattr(self, name) for name in self.__slots__):
            raise CustodyDenied(_ERROR)
        try:
            value, pins = snapshot_public_json([profile, independently_admitted_pins])
            if not all(callable(port) for port in (clock, authorize_current, monotonic_ns)):
                raise CustodyDenied(_ERROR)
            # Structural check only, using issue time. No clock/provider is
            # invoked during construction; every action rechecks actual time.
            if type(value) is not dict:
                raise CustodyDenied(_ERROR)
            review_transport_profile(value, pins, value.get("issued_at_ms"))
            object.__setattr__(self, "_profile", canonical(value))
            object.__setattr__(self, "_pins", canonical(pins))
            object.__setattr__(self, "_clock", clock)
            object.__setattr__(self, "_monotonic", monotonic_ns)
            object.__setattr__(self, "_authorize", authorize_current)
            object.__setattr__(self, "_lock", threading.Lock())
            object.__setattr__(self, "_retired", threading.Event())
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def require_current(self):
        if self._retired.is_set() or not self._lock.acquire(False):
            raise CustodyDenied(_ERROR)
        try:
            from imortal_custody.common import strict_json
            value, pins = strict_json(self._profile), strict_json(self._pins)
            started = self._monotonic()
            if type(started) is not int or started < 0:
                raise CustodyDenied(_ERROR)
            last = started
            def elapsed():
                nonlocal last
                current = self._monotonic()
                if (type(current) is not int or not last <= current < started + 5_000_000_000
                        or self._retired.is_set()):
                    raise CustodyDenied(_ERROR)
                last = current
            before = self._clock();elapsed()
            review_transport_profile(value, pins, before)
            argument = snapshot_public_json(value)
            # Only an independently accepted provider may supply this port.
            # A caller Boolean/label is never authorization.
            if self._authorize(argument) is not None or canonical(snapshot_public_json(argument)) != self._profile:
                raise CustodyDenied(_ERROR)
            elapsed()
            after = self._clock();elapsed()
            if type(after) is not int or type(before) is not int or after < before or after - before > 5000:
                raise CustodyDenied(_ERROR)
            review_transport_profile(value, pins, after)
            return None
        except Exception:
            self._retired.set()
            raise CustodyDenied(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
