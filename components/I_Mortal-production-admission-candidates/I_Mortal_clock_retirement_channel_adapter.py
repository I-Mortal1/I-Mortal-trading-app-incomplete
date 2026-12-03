"""I_Mortal unselected exact-envelope bridge; no native transport implementation."""
from I_Mortal_clock_retirement_client import I_MortalClockRetirementClient
from I_Mortal_clock_retirement_wire import encode_retirement_request
from I_Mortal_clock_retirement_channel_wire import (
    encode_channel_request, validate_channel_request, validate_channel_reply)

_ERROR = "I_MORTAL_CLOCK_RETIREMENT_CHANNEL_ADAPTER_DENIED"
_PURPOSE = "imortal-clock-retirement-v1"


class I_MortalClockRetirementChannelAdapter:
    __slots__ = ("_client",)

    def __setattr__(self, name, value):
        raise ValueError(_ERROR)

    def __delattr__(self, name):
        raise ValueError(_ERROR)

    def __init__(self, *, command, reason, binding, admission_scope,
                 require_outer_current, exchange_outer_once,
                 trusted_epoch_seconds, trusted_monotonic_ms,
                 escalate_uncertain, maximum_ms):
        if hasattr(self, "_client"):
            raise ValueError(_ERROR)
        try:
            if not all(callable(port) for port in (require_outer_current, exchange_outer_once,
                    trusted_epoch_seconds, trusted_monotonic_ms, escalate_uncertain)):
                raise ValueError(_ERROR)
            inner = encode_retirement_request(command, reason, binding)
            # Shape validation only; actual trusted currentness is checked at use.
            envelope = encode_channel_request(inner, admission_scope=admission_scope,
                expected_command=command, expected_reason=reason,
                expected_binding=binding, trusted_now=binding["issued_at"])
            command_copy, binding_copy, scope_copy = dict(command), dict(binding), dict(admission_scope)

            def admission():
                return dict(admission_scope=dict(scope_copy), expected_command=dict(command_copy),
                    expected_reason=reason, expected_binding=dict(binding_copy),
                    trusted_now=trusted_epoch_seconds())

            def exact(purpose, request):
                if type(purpose) is not str or purpose != _PURPOSE or type(request) is not bytes or request != inner:
                    raise ValueError(_ERROR)
                validate_channel_request(envelope, expected_inner_request=inner, **admission())

            def current(purpose, request):
                exact(purpose, request)
                # Completion ABI only. Factory must authenticate the outer/inner
                # mapping, same connection, policy/account scope and current epoch.
                if require_outer_current(_PURPOSE, envelope) is not None:
                    raise ValueError(_ERROR)
                exact(purpose, request)
                return None

            def exchange(purpose, request):
                current(purpose, request)
                reply = exchange_outer_once(_PURPOSE, envelope)
                current(purpose, request)
                return validate_channel_reply(envelope, reply,
                    expected_inner_request=inner, **admission())

            object.__setattr__(self, "_client", I_MortalClockRetirementClient(
                command=command_copy, reason=reason, binding=binding_copy,
                require_enrolled_current=current, exchange_enrolled_once=exchange,
                trusted_epoch_seconds=trusted_epoch_seconds,
                trusted_monotonic_ms=trusted_monotonic_ms,
                escalate_uncertain=escalate_uncertain, maximum_ms=maximum_ms))
        except Exception:
            raise ValueError(_ERROR) from None

    def retire(self):
        return self._client.retire()

    def retire_uncertain(self):
        self._client.retire_uncertain()
