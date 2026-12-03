"""I_Mortal unselected PUBLIC catalog consistency review; never authority."""
import hashlib
import re
from imortal_custody.common import CustodyDenied, canonical, hex_digest, snapshot_public_json

_SCHEMA = "i_mortal_enrollment_retirement_v1"
_RUNTIME = "i_mortal_retirement_runtime"
_ERROR = "I_MORTAL_RETIREMENT_CATALOG_DENIED"
_SIGNATURES = sorted([
    _SCHEMA + ".claim(bytea,bytea,bytea,bytea)",
    _SCHEMA + ".advance(bytea,bytea,bytea,bytea,integer,bytea,bytea)",
    _SCHEMA + ".read_phase(bytea,bytea,bytea,bytea,integer,bytea)",
])


def _require(condition):
    if not condition:
        raise CustodyDenied(_ERROR)


def _array(value, size):
    _require(type(value) is list and len(value) == size)
    return value


def _name(value):
    _require(type(value) is str and re.fullmatch(r"[a-z][a-z0-9_@.-]{0,126}", value) is not None)
    return value


def _acl(value):
    _require(value is None or type(value) is str and len(value) <= 16384)


def _hash(value):
    _require(type(value) is str and hex_digest(value) != "0" * 64)


def _review(catalog, independently_approved_digest, runtime_role):
    """Metadata consistency only. Approval pin MUST come from admitted authority."""
    try:
        value, expected = snapshot_public_json([catalog, independently_approved_digest])
        _hash(expected)
        fields = {"protocol", "database", "session_role", "current_role", "server_version",
                  "database_acl", "schema", "roles", "functions", "relations"}
        _require(type(value) is dict and set(value) == fields)
        wire = canonical(value)
        _require(0 < len(wire) <= 262144)
        _require(value["protocol"] == "I_Mortal-retirement-sql-catalog-v1"
                 and value["database"] == "i_mortal_native_enrollment")
        login = _name(value["session_role"])
        _require(value["current_role"] == (_RUNTIME if runtime_role else login) and login != _RUNTIME)
        _require(type(value["server_version"]) is str
                 and re.fullmatch(r"[1-9][0-9]{5}", value["server_version"]) is not None)
        _acl(value["database_acl"])
        schema = _array(value["schema"], 3)
        _require(schema[0] == _SCHEMA)
        owner = _name(schema[1])
        _require(owner == "i_mortal_retirement_owner" and owner not in (login, _RUNTIME))
        _acl(schema[2])
        roles = _array(value["roles"], 3)
        _require([_array(row, 9)[0] for row in roles] == sorted([login, owner, _RUNTIME]))
        for row in roles:
            _require(all(type(flag) is bool for flag in row[1:8]))
            _require(row[1:8] == [row[0] == login, False, False, False, False, False, False])
            _require(row[8] == ([[_RUNTIME, False, False, True]] if row[0] == login else []))
            for membership in row[8]:
                _array(membership, 4)
                _require(all(type(flag) is bool for flag in membership[1:]))
        functions = _array(value["functions"], 3)
        _require([_array(row, 9)[0] for row in functions] == _SIGNATURES)
        for row in functions:
            _require(row[1] == owner and row[3] is True and row[4] is False
                     and row[5] == "v" and row[6] == "u"
                     and row[7] == ["search_path=pg_catalog", "lock_timeout=1s"])
            _acl(row[2]); _hash(row[8])
        relations = _array(value["relations"], 6)
        names = [_array(row, 12)[0] for row in relations]
        _require(names == sorted(set(names)))
        _require(sorted(row[0] for row in relations if row[1] == "r") == ["attempts", "history"])
        _require(sum(row[1] == "i" for row in relations) == 4)
        for row in relations:
            _name(row[0]); _acl(row[3])
            _require(row[2] == owner and row[4] == "p" and row[5] is False and row[6] is False
                     and type(row[7]) is list and len(row[7]) <= 16
                     and type(row[8]) is list and len(row[8]) <= 64
                     and type(row[9]) is list and len(row[9]) <= 8
                     and row[10] == [] and row[11] is None)
            for column in row[7]:
                _array(column, 7); _name(column[0]); _hash(column[6])
                _require(column[1] in ("bytea", "integer") and type(column[2]) is bool
                         and column[3] == "" and column[4] == "" and column[5] == "-")
            for constraint in row[8]:
                _array(constraint, 7); _name(constraint[0]); _hash(constraint[6])
                _require(constraint[1] in ("c", "p", "u", "f", "n") and constraint[2] is True
                         and constraint[3] is True and constraint[4] is False and constraint[5] is False)
            for index in row[9]:
                _array(index, 5); _hash(index[4])
                _require(type(index[0]) is str and len(index[0]) <= 256
                         and index[1] is True and index[2] is True and index[3] is True)
        actual = hashlib.sha256(wire).hexdigest()
        _require(actual == expected)
        return {"kind": "unverified-public-retirement-sql-catalog-review", "catalog_digest": actual}
    except Exception:
        raise CustodyDenied(_ERROR) from None


def review_catalog_snapshot(catalog, independently_approved_digest):
    return _review(catalog, independently_approved_digest, False)


def review_runtime_catalog_snapshot(catalog, independently_approved_digest):
    # Separate independently admitted runtime-role pin; never normalize roles.
    return _review(catalog, independently_approved_digest, True)
