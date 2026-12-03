"""I_Mortal public outer envelope codec; never native admission or transport."""
import base64
import hashlib
import json
import re
from I_Mortal_clock_retirement_wire import validate_retirement_request, validate_retirement_reply

_ERROR = "I_MORTAL_CLOCK_RETIREMENT_CHANNEL_WIRE_DENIED"
_SCOPE = ("account_digest", "device_digest", "session_digest", "authority_namespace",
          "runtime_digest", "policy_digest", "store_epoch")
_PURPOSE = "imortal-clock-retirement-v1"


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _encode(value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if not 0 < len(raw) <= 4096:
        raise ValueError(_ERROR)
    return raw


def _scope(value):
    if (type(value) is not dict or any(type(k) is not str for k in value)
            or set(value) != set(_SCOPE) or any(type(v) is not str for v in value.values())):
        raise ValueError(_ERROR)
    result = dict(value)
    for name, item in result.items():
        if name == "store_epoch":
            if re.fullmatch(r"[1-9][0-9]{0,15}", item) is None or int(item) > 9007199254740991:
                raise ValueError(_ERROR)
        elif re.fullmatch(r"[a-f0-9]{64}", item) is None or item == "0" * 64:
            raise ValueError(_ERROR)
    return result


def _payload(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= 2048:
        raise ValueError(_ERROR)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unpayload(value):
    if (type(value) is not str or not 1 <= len(value) <= 2731
            or re.fullmatch(r"[A-Za-z0-9_-]+", value) is None):
        raise ValueError(_ERROR)
    raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    if _payload(raw) != value:
        raise ValueError(_ERROR)
    return raw


def _parse(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= 4096:
        raise ValueError(_ERROR)
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result or type(value) is not str:
                raise ValueError(_ERROR)
            result[key] = value
        return result
    value = json.loads(raw.decode("ascii"), object_pairs_hook=pairs)
    if type(value) is not dict or _encode(value) != raw:
        raise ValueError(_ERROR)
    return value


def encode_channel_request(inner_request, *, admission_scope, expected_command,
                           expected_reason, expected_binding, trusted_now):
    try:
        values = validate_retirement_request(inner_request, expected_command=expected_command,
            expected_reason=expected_reason, expected_binding=expected_binding, trusted_now=trusted_now)
        scope = _scope(admission_scope)
        if scope["authority_namespace"] != values[0].hex():
            raise ValueError(_ERROR)
        value = dict(scope, protocol="imortal-clock-retirement-channel-request-v1",
                     purpose=_PURPOSE, scope_digest=_digest(_encode(scope)),
                     inner_request_digest=_digest(inner_request), inner_wire=_payload(inner_request))
        return _encode(value)
    except Exception:
        raise ValueError(_ERROR) from None


def validate_channel_request(envelope, *, expected_inner_request, **admission):
    try:
        expected = encode_channel_request(expected_inner_request, **admission)
        if type(envelope) is not bytes or envelope != expected:
            raise ValueError(_ERROR)
        return expected_inner_request
    except Exception:
        raise ValueError(_ERROR) from None


def encode_channel_reply(request_envelope, inner_reply, *, expected_inner_request, **admission):
    try:
        validate_channel_request(request_envelope, expected_inner_request=expected_inner_request, **admission)
        validate_retirement_reply(expected_inner_request, inner_reply,
            expected_binding=admission["expected_binding"], trusted_now=admission["trusted_now"])
        scope = _scope(admission["admission_scope"])
        return _encode(dict(scope, protocol="imortal-clock-retirement-channel-reply-v1",
            purpose=_PURPOSE, scope_digest=_digest(_encode(scope)),
            request_digest=_digest(request_envelope), inner_request_digest=_digest(expected_inner_request),
            inner_reply=_payload(inner_reply)))
    except Exception:
        raise ValueError(_ERROR) from None


def validate_channel_reply(request_envelope, reply_envelope, *, expected_inner_request, **admission):
    try:
        validate_channel_request(request_envelope, expected_inner_request=expected_inner_request, **admission)
        value = _parse(reply_envelope)
        inner_reply = _unpayload(value["inner_reply"])
        expected = encode_channel_reply(request_envelope, inner_reply,
            expected_inner_request=expected_inner_request, **admission)
        if reply_envelope != expected:
            raise ValueError(_ERROR)
        return inner_reply
    except Exception:
        raise ValueError(_ERROR) from None
