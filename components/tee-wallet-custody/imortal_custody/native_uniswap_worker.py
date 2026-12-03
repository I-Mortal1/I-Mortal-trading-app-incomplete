"""I_Mortal one-shot dispatch on an independently approved native channel.

No listener, process authority, launch policy, key loader or accepting default.
The supervising controller supplies the typed factory/channel and expected
public binding on their owning thread. Deployment remains a separate gate.
"""
import math
import struct
import time
from .common import CustodyDenied, hex_digest, strict_json,snapshot_public_json
from .native_tls_handoff import NativeTlsHandoff
from .native_uniswap_admission import SignedNativeUniswapAdmission
from .native_uniswap_factory import ProtectedNativeUniswapInputFactory


def dispatch_native_uniswap(*, channel, factory, expected_binding):
    # Exact channel ownership transfers even when the factory/profile is
    # rejected. Never invoke cleanup methods on an unrecognized input object.
    owned_channel = type(channel) is NativeTlsHandoff
    owned_factory = False
    buffers = []
    try:
        if (not owned_channel
                or type(factory) is not ProtectedNativeUniswapInputFactory):
            raise ValueError()
        owned_factory = True
        fields = {'protocol', 'origin', 'policy_digest', 'workload_digest',
                  'release_digest', 'channel_spki_digest', 'nonce'}
        if (type(expected_binding) is not dict or len(expected_binding) != 7
                or any(type(k) is not str for k in expected_binding)
                or set(expected_binding) != fields
                or any(type(v) is not str or len(v) > 2048 for v in expected_binding.values())
                or expected_binding['protocol'] != 'imortal-attested-channel-v1'):
            raise ValueError()
        binding = snapshot_public_json(expected_binding)
        for name in fields - {'protocol', 'origin'}:
            hex_digest(binding[name])
        # Detach and validate public input before calling protected dependencies.
        ProtectedNativeUniswapInputFactory._profile(factory)
        factory.adapter.request_binding(snapshot_public_json(binding))
        ProtectedNativeUniswapInputFactory._profile(factory)
        started = last = time.monotonic()

        def remaining():
            nonlocal last
            tick = time.monotonic()
            if (type(tick) is not float or not math.isfinite(tick)
                    or not started <= last <= tick < started + 60):
                raise ValueError()
            last = tick
            ProtectedNativeUniswapInputFactory._profile(factory)
            return 60 - (tick - started)

        def current():
            remaining()
            if SignedNativeUniswapAdmission.authorize_current(factory.admission, channel=channel) is not True:
                raise ValueError()
            remaining()

        def read(count):
            result = bytearray()
            buffers.append(result)
            while len(result) < count:
                current()
                chunk = NativeTlsHandoff.read_owned(channel, count - len(result))
                try:
                    if type(chunk) is not bytearray or not 0 < len(chunk) <= count - len(result):
                        raise ValueError()
                    current()
                    result.extend(chunk)
                finally:
                    if type(chunk) is bytearray:
                        chunk[:] = b'\0' * len(chunk)
            return result

        current()  # Fresh independent admission before even public input.
        size = struct.unpack('!I', read(4))[0]
        if not 0 < size <= 4096:
            raise ValueError()
        request = strict_json(read(size))
        if (type(request) is not dict or set(request) != {'protocol', 'binding'}
                or request['protocol'] != 'imortal-uniswap-attestation-request-v1'
                or type(request['binding']) is not dict or request['binding'] != binding):
            raise ValueError()
        current()
        return ProtectedNativeUniswapInputFactory.serve(
            factory, channel=channel, binding=binding, remaining=remaining)
    except Exception:
        raise CustodyDenied('NATIVE_UNISWAP_WORKER_DENIED_OR_UNCERTAIN') from None
    finally:
        for value in buffers:
            value[:] = b'\0' * len(value)
        cleanup_failed = False
        if owned_factory:
            try:
                ProtectedNativeUniswapInputFactory.close(factory)
            except Exception:
                cleanup_failed = True
        if owned_channel:
            try:
                NativeTlsHandoff.close(channel)
            except Exception:
                cleanup_failed = True
        if cleanup_failed:
            raise CustodyDenied('NATIVE_UNISWAP_WORKER_DENIED_OR_UNCERTAIN') from None
