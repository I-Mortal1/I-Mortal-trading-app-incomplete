"""I_Mortal unselected private checkpoint/SQL orchestration, never authority."""
import hashlib
import threading

from imortal_custody.common import CustodyDenied, canonical, snapshot_public_json
from I_Mortal_enrollment_checkpoint_binding import I_MortalEnrollmentCheckpointBinding
from I_Mortal_enrollment_sql_adapter import I_MortalEnrollmentSqlAdapter
from I_Mortal_enrollment_sql_parameters import reservation_parameters
from I_Mortal_enrollment_account_fence import I_MortalEnrollmentAccountFence

_FIELDS = ("authority_namespace", "account_digest", "scope_digest", "attempt_digest",
           "runtime_digest", "policy_digest", "writer_generation")
_ERROR = "I_MORTAL_ENROLLMENT_COORDINATOR_DENIED_OR_UNCERTAIN"


class I_MortalEnrollmentReservationCoordinator:
    __slots__ = ("_checkpoint", "_fence", "_sql", "_command", "_claim", "_finish", "_quarantine",
                 "_current", "_clock", "_maximum_ms", "_thread", "_attempted", "_retired", "_lock")

    def __setattr__(self, name, value):
        raise CustodyDenied(_ERROR)

    def __delattr__(self, name):
        raise CustodyDenied(_ERROR)

    def __init__(self, *, checkpoint_binding, account_fence, sql_adapter, claim_owned, finish_owned,
                 quarantine_account, require_current, clock_ms, maximum_ms):
        if any(hasattr(self, name) for name in self.__slots__):
            raise CustodyDenied(_ERROR)
        try:
            if (type(checkpoint_binding) is not I_MortalEnrollmentCheckpointBinding
                    or type(account_fence) is not I_MortalEnrollmentAccountFence
                    or type(sql_adapter) is not I_MortalEnrollmentSqlAdapter
                    or type(maximum_ms) is not int or not 1 <= maximum_ms <= 60000
                    or not all(callable(port) for port in
                               (claim_owned, finish_owned, quarantine_account, require_current, clock_ms))):
                raise CustodyDenied(_ERROR)
            # Private exact-type composition only. Type/callability is NOT native
            # admission: factory must independently verify every provider/port.
            command = object.__getattribute__(sql_adapter, "_command")
            if type(command) is not tuple or len(command) != len(_FIELDS):
                raise CustodyDenied(_ERROR)
            action = snapshot_public_json(dict(zip(_FIELDS, command)))
            reservation_parameters(action, {"sequence": 0, "head": "1" * 64,
                                           "writer_generation": action["writer_generation"]})
            stream = hashlib.sha256(
                b"I_Mortal:ENROLLMENT-RESERVATION-CHECKPOINT-STREAM:V1\n"
                + bytes.fromhex(action["authority_namespace"])
                + bytes.fromhex(action["account_digest"])).hexdigest()
            if (object.__getattribute__(checkpoint_binding, "_stream") != stream
                    or object.__getattribute__(checkpoint_binding, "_writer") != action["writer_generation"]
                    or object.__getattribute__(sql_adapter, "_thread") != threading.get_ident()
                    or object.__getattribute__(sql_adapter, "_attempted")
                    or object.__getattribute__(sql_adapter, "_retired").is_set()
                    or object.__getattribute__(checkpoint_binding, "_retired").is_set()
                    or object.__getattribute__(account_fence, "_namespace") != action["authority_namespace"]
                    or object.__getattribute__(account_fence, "_account") != action["account_digest"]
                    or object.__getattribute__(account_fence, "_writer") != action["writer_generation"]
                    or object.__getattribute__(account_fence, "_retired").is_set()):
                raise CustodyDenied(_ERROR)
            for name, value in (
                ("_checkpoint", checkpoint_binding), ("_fence", account_fence), ("_sql", sql_adapter),
                ("_command", tuple(action[field] for field in _FIELDS)),
                ("_claim", claim_owned), ("_finish", finish_owned),
                ("_quarantine", quarantine_account), ("_current", require_current),
                ("_clock", clock_ms), ("_maximum_ms", maximum_ms),
                ("_thread", threading.get_ident()), ("_attempted", False),
                ("_retired", threading.Event()), ("_lock", threading.Lock())):
                object.__setattr__(self, name, value)
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def reserve(self):
        """No caller checkpoint/SQL/policy/handle inputs; no context is released."""
        if threading.get_ident() != self._thread or not self._lock.acquire(False):
            raise CustodyDenied(_ERROR)
        if self._retired.is_set() or self._attempted:
            # Duplicate calls must not turn a completed run into account-wide
            # quarantine or invoke any authority/SQL/ownership port again.
            self._lock.release()
            raise CustodyDenied(_ERROR)
        stage = "before-ownership"
        action = dict(zip(_FIELDS, self._command))
        started = last = None

        def tick():
            nonlocal started, last
            value = self._clock()
            if (type(value) is not int or not 0 <= value < 2**63
                    or self._retired.is_set()
                    or (last is not None and value < last)):
                raise CustodyDenied(_ERROR)
            if started is None:
                started = value
            if value - started >= self._maximum_ms:
                raise CustodyDenied(_ERROR)
            last = value

        def current():
            tick()
            if self._current() is not None:
                raise CustodyDenied(_ERROR)
            tick()
            if self._fence.require_clear() is not None:
                raise CustodyDenied(_ERROR)
            tick()

        def exact_port(port, *values):
            snapshots = snapshot_public_json(list(values))
            before = canonical(snapshots)
            if port(*snapshots) is not None or canonical(snapshot_public_json(snapshots)) != before:
                raise CustodyDenied(_ERROR)

        try:
            object.__setattr__(self, "_attempted", True)
            current()
            stage = "ownership"
            exact_port(self._claim, action)
            current()
            stage = "checkpoint-read"
            expected = self._checkpoint.read_expected()
            current()
            stage = "sql-reservation"
            committed = self._sql.reserve_after_independent_ownership(expected)
            current()
            stage = "checkpoint-advance"
            if self._checkpoint.advance_after_verified_commit(expected, committed) is not None:
                raise CustodyDenied(_ERROR)
            current()
            stage = "ownership-finalize"
            exact_port(self._finish, action, committed)
            current()
            return snapshot_public_json(committed)  # Metadata, NOT context/signing authority.
        except Exception:
            self._retired.set()
            self._checkpoint.retire_uncertain()
            self._sql.retire_uncertain()
            try:
                if self._fence.ensure_blocked(action, stage) is not None:
                    raise CustodyDenied(_ERROR)
            except Exception:
                # Never claim a durable fence when remote state is uncertain.
                # Independently admitted ownership/supervisor fencing must hold.
                pass
            try:
                # Independently admitted durable account fence, never a log-only
                # callback. Failure remains uncertain; no automatic retry/reset.
                exact_port(self._quarantine, action, stage)
            except Exception:
                pass
            raise CustodyDenied(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
        self._checkpoint.retire_uncertain()
        self._sql.retire_uncertain()
