"""I_Mortal unselected public SQL parameter/readback checks; never authority."""
import hashlib
import re

_FIELDS = ("authority_namespace", "server_key_digest", "nonce_digest",
           "reservation_digest", "request_digest", "context_digest")
_HEX = re.compile(r"[0-9a-f]{64}")
_ERROR = "I_MORTAL_CLOCK_REQUEST_BINDING_DENIED"
_SCHEMA = "i_mortal_clock_requests_v1"
_ARGS = ",".join(["%s"] * 6 + ["CAST(%s AS bigint)"])
_RESERVE = "SELECT phase,evidence_head FROM " + _SCHEMA + ".reserve(" + _ARGS + ")"
_CONSUME = "SELECT phase,evidence_head FROM " + _SCHEMA + ".consume(" + _ARGS + ",%s)"
_READ = ("SELECT " + ",".join(_FIELDS) + ",writer_generation,phase,evidence_head FROM "
         + _SCHEMA + ".read_state(" + _ARGS + ")")


def _digest(value):
    if type(value) is not str or _HEX.fullmatch(value) is None or value == "0" * 64:
        raise ValueError(_ERROR)
    return bytes.fromhex(value)


def _command(command):
    if type(command) is not dict or any(type(k) is not str for k in command):
        raise ValueError(_ERROR)
    if set(command) != set(_FIELDS + ("writer_generation",)):
        raise ValueError(_ERROR)
    values = tuple(_digest(command[name]) for name in _FIELDS)
    writer = command["writer_generation"]
    if type(writer) is not int or not 0 < writer < 2**63:
        raise ValueError(_ERROR)
    return values + (writer,)


def reservation_parameters(command):
    """Fixed SQL and bound public parameters; no SQL execution or authority."""
    return _RESERVE, _command(command)


def consumption_parameters(command, expected_head):
    return _CONSUME, _command(command) + (_digest(expected_head),)


def readback_parameters(command):
    return _READ, _command(command)


def _head(values, previous=None):
    domain = (b"I_Mortal:CLOCK-REQUEST-RESERVE:V1\n" if previous is None
              else b"I_Mortal:CLOCK-REQUEST-CONSUME:V1\n" + previous)
    return hashlib.sha256(domain + b"".join(values[:6])
                          + values[6].to_bytes(8, "big")).digest()


def _validate(values, phase, head, transition_row, stored_row):
    # Accept only immutable exact builtins. Driver normalization is a separate
    # protected boundary; no memoryview, custom getters or coercion here.
    if type(transition_row) is not tuple or len(transition_row) != 2:
        raise ValueError(_ERROR)
    if (type(transition_row[0]) is not int or transition_row[0] != phase
            or type(transition_row[1]) is not bytes or transition_row[1] != head):
        raise ValueError(_ERROR)
    if type(stored_row) is not tuple or len(stored_row) != 9:
        raise ValueError(_ERROR)
    if any(type(value) is not bytes for value in stored_row[:6]):
        raise ValueError(_ERROR)
    if (type(stored_row[6]) is not int or type(stored_row[7]) is not int
            or type(stored_row[8]) is not bytes):
        raise ValueError(_ERROR)
    expected = values + (phase, head)
    if stored_row != expected:
        raise ValueError(_ERROR)
    return expected


def validate_reserved(command, transition_row, stored_row):
    values = _command(command)
    return _validate(values, 0, _head(values), transition_row, stored_row)


def validate_consumed(command, expected_head, transition_row, stored_row):
    values = _command(command)
    previous = _digest(expected_head)
    # Only the exact reserve head of this command can be consumed.
    if previous != _head(values):
        raise ValueError(_ERROR)
    return _validate(values, 1, _head(values, previous), transition_row, stored_row)
