"""Encode the public first frame of protected Uniswap operator enrollment."""

import struct

from .common import CustodyDenied, canonical, hex_digest

_DIGEST_FIELDS = ('policy_digest', 'workload_digest', 'release_digest',
                  'channel_spki_digest', 'nonce')
_FIELDS = frozenset(('protocol', 'origin', *_DIGEST_FIELDS))


def encode_uniswap_operator_attestation_request(binding):
    """Frame public channel metadata for verification before private input."""
    try:
        if type(binding) is not dict or len(binding) != len(_FIELDS):
            raise ValueError()
        entries = tuple(binding.items())
        if any(type(key) is not str or type(value) is not str for key, value in entries):
            raise ValueError()
        snapshot = dict(entries)
        if (snapshot.keys() != _FIELDS
                or snapshot['protocol'] != 'imortal-attested-channel-v1'
                or not 0 < len(snapshot['origin']) <= 2048):
            raise ValueError()
        for field in _DIGEST_FIELDS:
            hex_digest(snapshot[field])
        payload = canonical({'protocol': 'imortal-uniswap-attestation-request-v1',
                             'binding': snapshot})
        if not 0 < len(payload) <= 4096:
            raise ValueError()
        return struct.pack('!I', len(payload)) + payload
    except (ValueError, CustodyDenied):
        raise CustodyDenied('UNISWAP_OPERATOR_ATTESTATION_REQUEST_DENIED') from None
