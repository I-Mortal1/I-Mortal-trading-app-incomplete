"""I_Mortal unselected private retirement SQL handoff; no connector/credentials."""
import threading
from imortal_custody.common import CustodyDenied, snapshot_public_json
from I_Mortal_enrollment_retirement_sql_parameters import (
    ADVANCE_SQL, READBACK_SQL, retirement_advance_parameters, retirement_readback_parameters)
from I_Mortal_enrollment_retirement_commit import validate_retirement_commit
_ERROR = "I_MORTAL_RETIREMENT_SQL_DENIED_OR_UNCERTAIN"
_FIELDS = ("authority_namespace", "account_digest", "attempt_digest", "runtime_digest",
           "policy_digest", "blocked_fence_head", "reservation_checkpoint_head",
           "blocked_fence_sequence", "reservation_checkpoint_sequence", "revocation_epoch",
           "old_writer_generation", "new_writer_generation")
_COLUMNS = ("authority_namespace", "account_digest", "attempt_digest", "request_digest",
            "phase", "previous_head", "receipt_digest", "evidence_head")


def _hex(value):
    if type(value) is not bytes or len(value) != 32 or value == bytes(32):
        raise CustodyDenied(_ERROR)
    return value.hex()


def _single(cursor, length):
    row = cursor.fetchone()
    if type(row) is not tuple or len(row) != length or cursor.fetchone() is not None:
        raise CustodyDenied(_ERROR)
    return row


class I_MortalRetirementSqlAdapter:
    __slots__ = ("_lease", "_request", "_receipt", "_thread", "_attempted", "_retired", "_lock")

    def __setattr__(self, name, value):
        raise CustodyDenied(_ERROR)

    def __delattr__(self, name):
        raise CustodyDenied(_ERROR)

    def __init__(self, *, admitted_lease, request, verified_receipt_digest):
        if any(hasattr(self, name) for name in self.__slots__):
            raise CustodyDenied(_ERROR)
        try:
            value, receipt = snapshot_public_json([request, verified_receipt_digest])
            retirement_advance_parameters(value, {"phase": 0, "evidence_head": "1" * 64}, receipt)
            if not callable(admitted_lease):
                raise CustodyDenied(_ERROR)
            for name, item in (("_lease", admitted_lease), ("_request", tuple(value[field] for field in _FIELDS)),
                               ("_receipt", receipt), ("_thread", threading.get_ident()), ("_attempted", False),
                               ("_retired", threading.Event()), ("_lock", threading.Lock())):
                object.__setattr__(self, name, item)
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def advance_after_verified_phase(self, expected):
        try:
            before = snapshot_public_json(expected)
            request = dict(zip(_FIELDS, self._request))
            parameters = retirement_advance_parameters(request, before, self._receipt)
            if threading.get_ident() != self._thread or not self._lock.acquire(False):
                raise CustodyDenied(_ERROR)
        except Exception:
            raise CustodyDenied(_ERROR) from None
        try:
            if self._attempted or self._retired.is_set():
                raise CustodyDenied(_ERROR)
            object.__setattr__(self, "_attempted", True)
            with self._lease() as connection:
                if self._retired.is_set():
                    raise CustodyDenied(_ERROR)
                with connection.transaction():
                    if self._retired.is_set():
                        raise CustodyDenied(_ERROR)
                    row = _single(connection.execute(ADVANCE_SQL, parameters), 2)
                    outcome = {"phase": row[0], "evidence_head": _hex(row[1])}
                    read_parameters = retirement_readback_parameters(request, outcome)
                    # Structural precommit check only, never stored-row proof.
                    echo = dict(zip(_COLUMNS, [*(item.hex() for item in parameters[:4]),
                        row[0], parameters[5].hex(), parameters[6].hex(), outcome["evidence_head"]]))
                    validate_retirement_commit(request, before, self._receipt, outcome, echo)
                    if self._retired.is_set():
                        raise CustodyDenied(_ERROR)
                status = connection.info.transaction_status
                if type(status) is not int or status != 0 or self._retired.is_set():
                    raise CustodyDenied(_ERROR)
                row = _single(connection.execute(READBACK_SQL, read_parameters), 8)
                stored = dict(zip(_COLUMNS, [_hex(item) if index != 4 else item
                                            for index, item in enumerate(row)]))
                verified = validate_retirement_commit(request, before, self._receipt, outcome, stored)
                status = connection.info.transaction_status
                if type(status) is not int or status != 0 or self._retired.is_set():
                    raise CustodyDenied(_ERROR)
            if self._retired.is_set():
                raise CustodyDenied(_ERROR)
            return verified
        except Exception:
            self._retired.set()
            raise CustodyDenied(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
