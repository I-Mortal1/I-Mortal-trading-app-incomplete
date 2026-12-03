"""I_Mortal unselected fixed PostgreSQL parameter mappings; no database access."""
from imortal_custody.common import CustodyDenied, hex_digest, snapshot_public_json

_HASH_FIELDS = ("authority_namespace", "account_digest", "scope_digest",
                "attempt_digest", "runtime_digest", "policy_digest")
_ERROR = "I_MORTAL_ENROLLMENT_SQL_PARAMETERS_DENIED"
RESERVE_SQL = (
    "SELECT decision,checkpoint_sequence,checkpoint_head,generation FROM "
    "i_mortal_enrollment_reservation_v1.reserve_fenced("
    "CAST(%s AS bytea),CAST(%s AS bytea),CAST(%s AS bytea),"
    "CAST(%s AS bytea),CAST(%s AS bytea),CAST(%s AS bytea),"
    "CAST(%s AS bigint),CAST(%s AS bigint),CAST(%s AS bytea))"
)
READBACK_SQL = (
    "SELECT authority_namespace,account_digest,scope_digest,attempt_digest,"
    "runtime_digest,policy_digest,writer_generation FROM "
    "i_mortal_enrollment_reservation_v1.read_reserved("
    "CAST(%s AS bytea),CAST(%s AS bytea),CAST(%s AS bytea),"
    "CAST(%s AS bytea),CAST(%s AS bytea),CAST(%s AS bytea),"
    "CAST(%s AS bigint),CAST(%s AS bigint),CAST(%s AS bytea))"
)


def _parameters(command, checkpoint, minimum_sequence, maximum_sequence):
    try:
        action, state = snapshot_public_json([command, checkpoint])
        if (type(action) is not dict or set(action) != {*_HASH_FIELDS, "writer_generation"}
                or type(state) is not dict
                or set(state) != {"sequence", "head", "writer_generation"}):
            raise CustodyDenied(_ERROR)
        generation = action["writer_generation"]
        if (type(generation) is not int or not 0 < generation < 2**63
                or type(state["writer_generation"]) is not int
                or state["writer_generation"] != generation
                or type(state["sequence"]) is not int
                or not minimum_sequence <= state["sequence"] <= maximum_sequence):
            raise CustodyDenied(_ERROR)
        values = []
        for value in [*(action[field] for field in _HASH_FIELDS), state["head"]]:
            if type(value) is not str or hex_digest(value) == "0" * 64:
                raise CustodyDenied(_ERROR)
            values.append(bytes.fromhex(value))
        return (*values[:6], generation, state["sequence"], values[6])
    except Exception:
        raise CustodyDenied(_ERROR) from None


def reservation_parameters(command, expected):
    return _parameters(command, expected, 0, 2**63 - 3)


def readback_parameters(command, committed):
    return _parameters(command, committed, 1, 2**63 - 2)
