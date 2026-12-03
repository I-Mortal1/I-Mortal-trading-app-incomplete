"""I_Mortal unselected retirement ordering; never native-provider admission."""
import threading
from imortal_custody.common import CustodyDenied, canonical, hex_digest, snapshot_public_json

_ERROR = "I_MORTAL_ENROLLMENT_RETIREMENT_DENIED_OR_UNCERTAIN"
_PHASES = ("block_admission", "revoke_authority", "drain_inflight", "reconcile_commits",
           "transition_writer", "verify_durable_readback")
_DIGESTS = ("authority_namespace", "account_digest", "attempt_digest", "runtime_digest",
            "policy_digest", "blocked_fence_head", "reservation_checkpoint_head")
_FIELDS = (*_DIGESTS, "blocked_fence_sequence", "reservation_checkpoint_sequence",
           "revocation_epoch", "old_writer_generation", "new_writer_generation")


class I_MortalEnrollmentRetirementCoordinator:
    __slots__ = ("_request", "_ports", "_current", "_quarantine", "_clock", "_maximum",
                 "_thread", "_lock", "_attempted", "_retired")

    def __setattr__(self, name, value):
        raise CustodyDenied(_ERROR)

    def __delattr__(self, name):
        raise CustodyDenied(_ERROR)

    def __init__(self, *, request, phases, require_runtime_current, quarantine_account,
                 clock_ms, maximum_ms):
        if any(hasattr(self, name) for name in self.__slots__):
            raise CustodyDenied(_ERROR)
        try:
            value = snapshot_public_json(request)
            if type(value) is not dict or set(value) != set(_FIELDS):
                raise CustodyDenied(_ERROR)
            for name in _DIGESTS:
                if type(value[name]) is not str or hex_digest(value[name]) == "0" * 64:
                    raise CustodyDenied(_ERROR)
            for name, minimum in (("blocked_fence_sequence", 1),
                                  ("reservation_checkpoint_sequence", 0), ("revocation_epoch", 1)):
                if type(value[name]) is not int or not minimum <= value[name] <= 2**63 - 2:
                    raise CustodyDenied(_ERROR)
            old, new = value["old_writer_generation"], value["new_writer_generation"]
            if (type(old) is not int or not 1 <= old <= 2**63 - 2
                    or type(new) is not int or new != old + 1
                    or type(phases) is not dict or set(phases) != set(_PHASES)
                    or not all(callable(phases[name]) for name in _PHASES)
                    or not all(callable(port) for port in
                               (require_runtime_current, quarantine_account, clock_ms))
                    or type(maximum_ms) is not int or not 1 <= maximum_ms <= 60000):
                raise CustodyDenied(_ERROR)
            for name, item in (("_request", tuple(value[field] for field in _FIELDS)),
                               ("_ports", tuple(phases[phase] for phase in _PHASES)),
                               ("_current", require_runtime_current), ("_quarantine", quarantine_account),
                               ("_clock", clock_ms), ("_maximum", maximum_ms),
                               ("_thread", threading.get_ident()), ("_lock", threading.Lock()),
                               ("_attempted", False), ("_retired", threading.Event())):
                object.__setattr__(self, name, item)
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def retire(self):
        if threading.get_ident() != self._thread or not self._lock.acquire(False):
            raise CustodyDenied(_ERROR)
        if self._attempted or self._retired.is_set():
            self._lock.release()
            raise CustodyDenied(_ERROR)
        request = dict(zip(_FIELDS, self._request))
        stage = "before-block"
        started = last = None

        def tick():
            nonlocal started, last
            now = self._clock()
            if (type(now) is not int or not 0 <= now < 2**63 or self._retired.is_set()
                    or (last is not None and now < last)):
                raise CustodyDenied(_ERROR)
            if started is None:
                started = now
            if now - started >= self._maximum:
                raise CustodyDenied(_ERROR)
            last = now

        def current():
            tick()
            if self._current() is not None:
                raise CustodyDenied(_ERROR)
            tick()

        try:
            object.__setattr__(self, "_attempted", True)
            for stage, port in zip(_PHASES, self._ports):
                current()
                value = snapshot_public_json(request)
                before = canonical(value)
                # Completion ABI only, not proof of service provenance/durability.
                if port(value) is not None or canonical(snapshot_public_json(value)) != before:
                    raise CustodyDenied(_ERROR)
                current()
            return {"state": "retirement-phases-completed", "sensitive_admission_allowed": False,
                    "recovery_authorized": False}
        except Exception:
            self._retired.set()
            try:
                # Cleanup remains available after expiry/revocation; external
                # guardian must bound it and persist uncertainty across restart.
                self._quarantine(snapshot_public_json(request), stage)
            except Exception:
                pass
            raise CustodyDenied(_ERROR) from None
        finally:
            self._lock.release()
