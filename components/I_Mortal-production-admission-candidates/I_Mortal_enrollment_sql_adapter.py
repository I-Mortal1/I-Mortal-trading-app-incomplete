"""I_Mortal unselected native-owned SQL handoff; no connector or credentials."""
import threading
from imortal_custody.common import CustodyDenied, snapshot_public_json
from I_Mortal_enrollment_sql_parameters import (
    RESERVE_SQL, READBACK_SQL, reservation_parameters, readback_parameters,
)
from I_Mortal_enrollment_commit_validator import validate_reserved_commit

_FIELDS = ("authority_namespace", "account_digest", "scope_digest",
           "attempt_digest", "runtime_digest", "policy_digest", "writer_generation")
_ERROR = "I_MORTAL_ENROLLMENT_SQL_HANDOFF_INVALID_OR_UNCERTAIN"


def _single(cursor, size):
    row = cursor.fetchone()
    if type(row) is not tuple or len(row) != size or cursor.fetchone() is not None:
        raise CustodyDenied(_ERROR)
    return row


def _bytes32(value):
    if type(value) is not bytes or len(value) != 32 or value == bytes(32):
        raise CustodyDenied(_ERROR)
    return value.hex()


class I_MortalEnrollmentSqlAdapter:
    __slots__ = ("_lease", "_command", "_thread", "_attempted", "_lock", "_retired")

    def __setattr__(self, name, value):
        raise CustodyDenied(_ERROR)

    def __delattr__(self, name):
        raise CustodyDenied(_ERROR)

    def __init__(self, *, admitted_lease, command):
        if any(hasattr(self, name) for name in self.__slots__):
            raise CustodyDenied(_ERROR)
        try:
            action = snapshot_public_json(command)
            if type(action) is not dict or not callable(admitted_lease):
                raise CustodyDenied(_ERROR)
            reservation_parameters(action, {"sequence": 0, "head": "1" * 64,
                                           "writer_generation": action.get("writer_generation")})
            object.__setattr__(self, "_lease", admitted_lease)
            object.__setattr__(self, "_command", tuple(action[field] for field in _FIELDS))
            object.__setattr__(self, "_thread", threading.get_ident())
            object.__setattr__(self, "_attempted", False)
            object.__setattr__(self, "_lock", threading.Lock())
            object.__setattr__(self, "_retired", threading.Event())
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def reserve_after_independent_ownership(self, expected):
        # This method DOES NOT establish ownership: admitted native orchestrator
        # must durably burn the exact command BEFORE invoking this private port.
        try:
            before = snapshot_public_json(expected)
            command = dict(zip(_FIELDS, self._command))
            parameters = reservation_parameters(command, before)
            if threading.get_ident() != self._thread or not self._lock.acquire(False):
                raise CustodyDenied(_ERROR)
        except Exception:
            raise CustodyDenied(_ERROR) from None
        try:
            if self._retired.is_set() or self._attempted:
                raise CustodyDenied(_ERROR)
            object.__setattr__(self, "_attempted", True)
            with self._lease() as connection:
                if self._retired.is_set():
                    raise CustodyDenied(_ERROR)
                with connection.transaction():
                    if self._retired.is_set():
                        raise CustodyDenied(_ERROR)
                    row = _single(connection.execute(RESERVE_SQL, parameters), 4)
                    if type(row[0]) is not str or row[0] != "reserved":
                        raise CustodyDenied(_ERROR)
                    outcome = {"decision": row[0], "checkpoint_sequence": row[1],
                               "checkpoint_head": _bytes32(row[2]), "generation": row[3]}
                    committed = {"sequence": row[1], "head": outcome["checkpoint_head"],
                                 "writer_generation": row[3]}
                    read_parameters = readback_parameters(command, committed)
                    # Check SQL outcome/expected transition before allowing commit.
                    # This command echo is structural only; actual stored-row
                    # provenance is checked separately after commit below.
                    validate_reserved_commit(before, command, outcome, command)
                    if self._retired.is_set():
                        raise CustodyDenied(_ERROR)
                # Transaction exit/commit must succeed before a fresh read.
                status = connection.info.transaction_status
                if type(status) is not int or status != 0 or self._retired.is_set():
                    raise CustodyDenied(_ERROR)
                stored = _single(connection.execute(READBACK_SQL, read_parameters), 7)
                record = dict(zip(_FIELDS, [*(_bytes32(v) for v in stored[:6]), stored[6]]))
                validated = validate_reserved_commit(before, command, outcome, record)
                status = connection.info.transaction_status
                if type(status) is not int or status != 0 or self._retired.is_set():
                    raise CustodyDenied(_ERROR)
            # Lease cleanup/authorization must also complete before returning.
            if self._retired.is_set():
                raise CustodyDenied(_ERROR)
            return validated
        except Exception:
            self._retired.set()
            raise CustodyDenied(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
