"""I_Mortal UNSELECTED public reservation consistency check, never authority."""
import hashlib
from imortal_custody.common import CustodyDenied, hex_digest, snapshot_public_json

_HASH_FIELDS = ("authority_namespace", "account_digest", "scope_digest",
                "attempt_digest", "runtime_digest", "policy_digest")
_ERROR = "I_MORTAL_ENROLLMENT_COMMIT_INVALID_OR_UNCERTAIN"


def _shape(value, fields):
    if type(value) is not dict or set(value) != set(fields):
        raise CustodyDenied(_ERROR)
    return value


def _digest(value):
    if type(value) is not str or hex_digest(value) == "0" * 64:
        raise CustodyDenied(_ERROR)
    return value


def validate_reserved_commit(expected, command, result, reservation_readback):
    """Return detached checkpoint metadata after exact public consistency only.

    Native orchestrator must authenticate all sources and verify actual commit.
    No SQL, checkpoint transport, signer or provider is invoked by this function.
    """
    try:
        before, action, outcome, row = snapshot_public_json(
            [expected, command, result, reservation_readback]
        )
        _shape(before, ("sequence", "head", "writer_generation"))
        _shape(action, (*_HASH_FIELDS, "writer_generation"))
        _shape(outcome, ("decision", "checkpoint_sequence", "checkpoint_head", "generation"))
        _shape(row, (*_HASH_FIELDS, "writer_generation"))
        if type(before["sequence"]) is not int or not 0 <= before["sequence"] <= 2**63 - 3:
            raise CustodyDenied(_ERROR)
        generation = before["writer_generation"]
        if type(generation) is not int or not 0 < generation < 2**63:
            raise CustodyDenied(_ERROR)
        _digest(before["head"])
        for field in _HASH_FIELDS:
            _digest(action[field])
            _digest(row[field])
        if (type(action["writer_generation"]) is not int
                or type(row["writer_generation"]) is not int
                or action["writer_generation"] != generation
                or row != action):
            raise CustodyDenied(_ERROR)
        if (type(outcome["decision"]) is not str or outcome["decision"] != "reserved"
                or type(outcome["checkpoint_sequence"]) is not int
                or outcome["checkpoint_sequence"] != before["sequence"] + 1
                or type(outcome["generation"]) is not int
                or outcome["generation"] != generation):
            raise CustodyDenied(_ERROR)
        _digest(outcome["checkpoint_head"])
        frame = (b"I_Mortal:ENROLLMENT-RESERVATION-CHECKPOINT:V1\n"
                 + bytes.fromhex(before["head"])
                 + outcome["checkpoint_sequence"].to_bytes(8, "big")
                 + generation.to_bytes(8, "big")
                 + b"".join(bytes.fromhex(action[field]) for field in _HASH_FIELDS))
        computed = hashlib.sha256(frame).hexdigest()
        if computed != outcome["checkpoint_head"] or computed == before["head"]:
            raise CustodyDenied(_ERROR)
        return {"sequence": outcome["checkpoint_sequence"], "head": computed,
                "writer_generation": generation}
    except Exception:
        raise CustodyDenied(_ERROR) from None
