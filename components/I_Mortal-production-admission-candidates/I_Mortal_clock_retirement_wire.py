"""I_Mortal unselected bounded public wire codec; not an enrolled channel."""
import hashlib
import json
import re
from I_Mortal_clock_retirement_binding import retirement_parameters, validate_retirement

_ERROR = "I_MORTAL_CLOCK_RETIREMENT_WIRE_DENIED"
_FIELDS = ("authority_namespace", "server_key_digest", "nonce_digest",
           "reservation_digest", "request_digest", "context_digest")
_BINDING = ("channel_binding_digest", "authority_epoch", "nonce", "issued_at", "expires_at")
_REQUEST_FIELDS = set(_FIELDS + ("writer_generation", "reason_code", "protocol", "operation") + _BINDING)
_REPLY_FIELDS = _REQUEST_FIELDS | {"envelope_digest", "retirement_head"}
_HEX = re.compile(r"[a-f0-9]{64}")
_UINT = re.compile(r"[1-9][0-9]{0,18}")


def _hex(value):
    if type(value) is not str or _HEX.fullmatch(value) is None or value == "0" * 64:
        raise ValueError(_ERROR)
    return value


def _integer(value):
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError(_ERROR)
    return value


def _decimal(value):
    if type(value) is not str or _UINT.fullmatch(value) is None:
        raise ValueError(_ERROR)
    return _integer(int(value))


def _binding(value):
    if (type(value) is not dict or any(type(k) is not str for k in value)
            or set(value) != set(_BINDING)):
        raise ValueError(_ERROR)
    result = {"channel_binding_digest": _hex(value["channel_binding_digest"]),
              "authority_epoch": str(_integer(value["authority_epoch"])),
              "nonce": _hex(value["nonce"]),
              "issued_at": str(_integer(value["issued_at"])),
              "expires_at": str(_integer(value["expires_at"]))}
    if not 1 <= int(result["expires_at"]) - int(result["issued_at"]) <= 60:
        raise ValueError(_ERROR)
    return result


def _encode(value):
    wire = json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":")).encode("ascii")
    if not 0 < len(wire) <= 2048:
        raise ValueError(_ERROR)
    return wire


def _pairs(entries):
    result = {}
    for key, value in entries:
        if key in result:
            raise ValueError(_ERROR)
        result[key] = value
    return result


def _parse(wire, reply=False):
    if type(wire) is not bytes or not 0 < len(wire) <= 2048:
        raise ValueError(_ERROR)
    value = json.loads(wire.decode("ascii"), object_pairs_hook=_pairs)
    if (type(value) is not dict or set(value) != (_REPLY_FIELDS if reply else _REQUEST_FIELDS)
            or any(type(v) is not str for v in value.values()) or _encode(value) != wire):
        raise ValueError(_ERROR)
    protocol = "imortal-clock-retirement-reply-v1" if reply else "imortal-clock-retirement-request-v1"
    if value["protocol"] != protocol or value["operation"] != ("retired" if reply else "retire"):
        raise ValueError(_ERROR)
    command = {key: value[key] for key in _FIELDS}
    command["writer_generation"] = _decimal(value["writer_generation"])
    if value["reason_code"] not in ("0", "1", "2", "3"):
        raise ValueError(_ERROR)
    reason = int(value["reason_code"])
    retirement_parameters(command, reason)
    binding = {key: value[key] for key in _BINDING}
    for key in ("authority_epoch", "issued_at", "expires_at"):
        binding[key] = _decimal(binding[key])
    _binding(binding)
    if reply:
        _hex(value["envelope_digest"])
        _hex(value["retirement_head"])
    return value, command, reason, binding


def encode_retirement_request(command, reason, binding):
    try:
        _, params = retirement_parameters(command, reason)
        value = dict(zip(_FIELDS, (v.hex() for v in params[:6])))
        value.update(writer_generation=str(params[6]), reason_code=str(params[7]),
                     protocol="imortal-clock-retirement-request-v1", operation="retire")
        value.update(_binding(binding))
        return _encode(value)
    except Exception:
        raise ValueError(_ERROR) from None


def _current(request_wire, expected_binding, trusted_now):
    value, command, reason, binding = _parse(request_wire)
    if (_binding(expected_binding) != _binding(binding)
            or not binding["issued_at"] <= _integer(trusted_now) < binding["expires_at"]):
        raise ValueError(_ERROR)
    return value, command, reason


def validate_retirement_request(request_wire, *, expected_command, expected_reason,
                                expected_binding, trusted_now):
    """Match independently admitted scope; this function supplies no admission."""
    try:
        expected = encode_retirement_request(expected_command, expected_reason, expected_binding)
        if type(request_wire) is not bytes or request_wire != expected:
            raise ValueError(_ERROR)
        _, command, reason = _current(request_wire, expected_binding, trusted_now)
        return retirement_parameters(command, reason)[1]
    except Exception:
        raise ValueError(_ERROR) from None


def encode_retirement_reply(request_wire, stored_row, *, expected_binding, trusted_now):
    try:
        value, command, reason = _current(request_wire, expected_binding, trusted_now)
        if type(stored_row) is not tuple or len(stored_row) != 9:
            raise ValueError(_ERROR)
        verified = validate_retirement(command, reason, (stored_row[8],), stored_row)
        value.update(protocol="imortal-clock-retirement-reply-v1", operation="retired",
                     envelope_digest=hashlib.sha256(request_wire).hexdigest(),
                     retirement_head=verified[8].hex())
        return _encode(value)
    except Exception:
        raise ValueError(_ERROR) from None


def validate_retirement_reply(request_wire, reply_wire, *, expected_binding, trusted_now):
    try:
        request, _, _ = _current(request_wire, expected_binding, trusted_now)
        reply, command, reason, _ = _parse(reply_wire, reply=True)
        expected = dict(request, protocol="imortal-clock-retirement-reply-v1", operation="retired",
                        envelope_digest=hashlib.sha256(request_wire).hexdigest(),
                        retirement_head=reply["retirement_head"])
        if reply != expected:
            raise ValueError(_ERROR)
        _, values = retirement_parameters(command, reason)
        head = bytes.fromhex(reply["retirement_head"])
        return validate_retirement(command, reason, (head,), values + (head,))
    except Exception:
        raise ValueError(_ERROR) from None
