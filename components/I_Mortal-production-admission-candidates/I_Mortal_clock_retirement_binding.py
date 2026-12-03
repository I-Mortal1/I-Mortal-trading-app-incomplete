"""I_Mortal unselected exact retirement data binding; no guardian authority."""
import hashlib
from I_Mortal_clock_request_binding import reservation_parameters

_ERROR = "I_MORTAL_CLOCK_RETIREMENT_BINDING_DENIED"
_SCHEMA = "i_mortal_clock_requests_v1"
_ARGS = ",".join(["%s"] * 6 + ["CAST(%s AS bigint)", "CAST(%s AS integer)"])
_COLUMNS = ("authority_namespace,server_key_digest,nonce_digest,reservation_digest,"
            "request_digest,context_digest,writer_generation,reason_code,retirement_head")


def _values(command, reason):
    if type(reason) is not int or reason not in (0, 1, 2, 3):
        raise ValueError(_ERROR)
    _, values = reservation_parameters(command)
    return values + (reason,)


def _head(values):
    return hashlib.sha256(
        b"I_Mortal:CLOCK-REQUEST-RETIRE:V1\n" + b"".join(values[:6])
        + values[6].to_bytes(8, "big") + values[7].to_bytes(4, "big")).digest()


def retirement_parameters(command, reason):
    try:
        return ("SELECT retirement_head FROM " + _SCHEMA + ".retire_request("
                + _ARGS + ")"), _values(command, reason)
    except Exception:
        raise ValueError(_ERROR) from None


def retirement_readback_parameters(command, reason):
    try:
        return ("SELECT " + _COLUMNS + " FROM " + _SCHEMA + ".read_retired("
                + _ARGS + ")"), _values(command, reason)
    except Exception:
        raise ValueError(_ERROR) from None


def validate_retirement(command, reason, transition_row, stored_row):
    """Consistency only; commit, actor, currentness and rollback proof are external."""
    try:
        values = _values(command, reason)
        head = _head(values)
        if (type(transition_row) is not tuple or len(transition_row) != 1
                or type(transition_row[0]) is not bytes or transition_row[0] != head):
            raise ValueError(_ERROR)
        if type(stored_row) is not tuple or len(stored_row) != 9:
            raise ValueError(_ERROR)
        if (any(type(v) is not bytes for v in stored_row[:6])
                or type(stored_row[6]) is not int or type(stored_row[7]) is not int
                or type(stored_row[8]) is not bytes):
            raise ValueError(_ERROR)
        expected = values + (head,)
        if stored_row != expected:
            raise ValueError(_ERROR)
        return expected
    except Exception:
        raise ValueError(_ERROR) from None
