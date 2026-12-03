"""I_Mortal public signing-intent codec; never capability issuance or authority.

Trusted native admission must independently resolve and compare every binding,
check current revocation and reserve durable single-use state. This parser has
no signer, key resolver, network, filesystem, environment or execution ports.
An intent digest is public correlation data, never a signing capability.
"""
from dataclasses import dataclass
import hashlib
import json
import re

from .common import CustodyDenied

ROLES = frozenset((
    'manual_wallet', 'agent_trade', 'device_approval', 'account_authentication',
    'device_linking', 'recovery', 'shared_custody', 'root_authority',
    'release_approval', 'checkpoint', 'transport_identity',
))
_IDENTITIES = ('tenant', 'account', 'device', 'session', 'provider', 'network', 'audience')
_DIGESTS = ('immutable_key_version', 'exact_operation_digest', 'consent', 'nonce')
_FIELDS = frozenset((*_IDENTITIES, *_DIGESTS, 'protocol', 'role', 'authority_epoch', 'issued_at', 'expiry'))
_PROTOCOL = 'imortal-treasury-jit-intent-v1'
_DOMAIN = b'I-MORTAL:TREASURY-JIT-INTENT:V1\x00'


def _deny():
    raise CustodyDenied('TREASURY_JIT_INTENT_INVALID')


@dataclass(frozen=True, slots=True)
class PublicSigningIntent:
    # Immutable canonical bytes only. Constructing this object grants no authority.
    canonical: bytes

    def digest(self):
        return hashlib.sha256(_DOMAIN + self.canonical).hexdigest()


def parse_public_signing_intent(raw, *, now):
    """Validate bounded PUBLIC bytes against a trusted supplied integer clock.

    Identity labels are non-secret registry identifiers, not endpoints or paths.
    immutable_key_version is SHA-256 of the independently enrolled immutable
    provider reference; it is neither a key nor a caller-selected lookup path.
    No claim is made that the supplied clock or these statements are authentic.
    """
    if type(raw) is not bytes or not 1 <= len(raw) <= 4096 or type(now) is not int or not 0 <= now < 1 << 63:
        _deny()

    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                _deny()
            out[key] = value
        return out

    try:
        value = json.loads(raw.decode('ascii'), object_pairs_hook=pairs,
                           parse_constant=lambda _: _deny())
    except (ValueError, UnicodeError, RecursionError):
        _deny()
    if type(value) is not dict or set(value) != _FIELDS:
        _deny()
    if value['protocol'] != _PROTOCOL or type(value['role']) is not str or value['role'] not in ROLES:
        _deny()
    for field in _IDENTITIES:
        item = value[field]
        if type(item) is not str or not re.fullmatch(r'[a-z0-9][a-z0-9._:-]{0,127}', item):
            _deny()
        if '..' in item:
            _deny()
    for field in _DIGESTS:
        item = value[field]
        if type(item) is not str or not re.fullmatch(r'[0-9a-f]{64}', item) or item == '0' * 64:
            _deny()
    for field in ('authority_epoch', 'issued_at', 'expiry'):
        item = value[field]
        if type(item) is not int or not 0 <= item < 1 << 63:
            _deny()
    if value['authority_epoch'] == 0 or not value['issued_at'] <= now < value['expiry'] or not 0 < value['expiry'] - value['issued_at'] <= 60:
        _deny()
    canonical = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    return PublicSigningIntent(canonical)
