"""I_Mortal public native request encoding, not issuer or signing authority."""
import hashlib
import json
import struct

from .treasury_jit_intent import parse_public_signing_intent

ROLE_IDS = (
    'manual_wallet', 'agent_trade', 'device_approval', 'account_authentication',
    'device_linking', 'recovery', 'shared_custody', 'root_authority',
    'release_approval', 'checkpoint', 'transport_identity',
)
_IDENTITIES = ('tenant', 'account', 'device', 'session', 'provider', 'network', 'audience')
_DIGESTS = ('immutable_key_version', 'exact_operation_digest', 'consent', 'nonce')


def encode_public_native_jit_request(raw, *, now):
    # Parse fresh bounded bytes; never trust a caller-constructed wrapper object.
    intent = parse_public_signing_intent(raw, now=now)
    value = json.loads(intent.canonical)
    identities = [hashlib.sha256(b'I-MORTAL:TREASURY-JIT-IDENTITY:V1\x00' +
                  name.encode('ascii') + b'\x00' + value[name].encode('ascii')).digest()
                  for name in _IDENTITIES]
    header = struct.pack('>8sIIQQQ', b'IMJIT001', ROLE_IDS.index(value['role']) + 1,
                         0, value['authority_epoch'], value['issued_at'], value['expiry'])
    return header + b''.join(identities) + b''.join(bytes.fromhex(value[name]) for name in _DIGESTS)
