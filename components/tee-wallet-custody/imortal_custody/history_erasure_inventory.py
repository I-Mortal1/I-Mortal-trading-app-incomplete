"""Unselected read-only verifier for protected history erasure inventories."""

import re
from types import FunctionType, MethodType

from .common import CustodyDenied, digest, snapshot_public_json
from .history_chunk_erasure_evidence import _DIGEST_FIELDS, _FIELDS
from .history_chunk_records import _is_digest


_DENIED = 'PROTECTED_HISTORY_ERASURE_INVENTORY_DENIED'
_DOMAIN = re.compile(r'[a-z][a-z0-9-]{0,62}')
_INVENTORY_PROTOCOL = 'imortal-history-key-erasure-inventory-v1'
_DESTRUCTION_PROTOCOL = 'imortal-history-key-destruction-evidence-v1'


def _ref(value):
    return _is_digest(value) and value != '0' * 64


def _identity(port):
    return port.__self__ if type(port) is MethodType else port


class HistoryErasureInventoryVerifier:
    """Compose independently admitted inventory and destruction evidence readers.

    The host must authenticate both evidence sources and provide the complete
    roster. No key material or provider mutation capability is accepted here.
    """

    def __init__(self, *, domains, target_domain, provider_digest, read_inventory,
                 read_destruction, clock, max_inventory_age):
        if (type(domains) is not tuple or not 1 <= len(domains) <= 64
                or any(type(name) is not str or _DOMAIN.fullmatch(name) is None for name in domains)
                or domains != tuple(sorted(set(domains))) or type(target_domain) is not str
                or target_domain not in domains
                or not _ref(provider_digest)
                or any(type(port) not in (FunctionType, MethodType)
                       for port in (read_inventory, read_destruction, clock))
                or _identity(read_inventory) is _identity(read_destruction)
                or type(max_inventory_age) is not int or not 1 <= max_inventory_age <= 3600):
            raise CustodyDenied(_DENIED)
        self._domains, self._target = domains, target_domain
        self._provider, self._clock, self._max_age = provider_digest, clock, max_inventory_age
        self._inventory, self._destruction = read_inventory, read_destruction
        self._roster = digest({'protocol': 'imortal-history-key-inventory-roster-v1',
                               'domains': list(domains), 'targetDomain': target_domain})

    def verify(self, binding, claim):
        try:
            claim = snapshot_public_json(claim)
            if (not _ref(binding) or type(claim) is not dict or set(claim) != _FIELDS
                    or any(not _ref(claim[key]) for key in _DIGEST_FIELDS)
                    or claim['providerState'] != 'destroyed'
                    or type(claim['remainingKeyCopies']) is not int or claim['remainingKeyCopies'] != 0):
                raise ValueError()
            last = -1

            def now():
                nonlocal last
                current = self._clock()
                if type(current) is not int or not 0 <= current <= 2**53 - 1 or current < last:
                    raise ValueError()
                last = current
                return current

            def inventory():
                value = snapshot_public_json(self._inventory(binding, claim['exclusiveInventoryDigest']))
                if (type(value) is not dict or set(value) != {
                        'protocol', 'keyBindingDigest', 'rosterDigest', 'observedAt', 'expiresAt', 'domains'}
                        or value['protocol'] != _INVENTORY_PROTOCOL or value['keyBindingDigest'] != claim['keyBindingDigest']
                        or value['rosterDigest'] != self._roster or digest(value) != claim['exclusiveInventoryDigest']
                        or type(value['observedAt']) is not int or type(value['expiresAt']) is not int
                        or not 0 <= value['observedAt'] <= now() < value['expiresAt'] <= 2**53 - 1
                        or value['expiresAt'] - value['observedAt'] > self._max_age
                        or type(value['domains']) is not list or len(value['domains']) != len(self._domains)):
                    raise ValueError()
                for domain, row in zip(self._domains, value['domains'], strict=True):
                    if (type(row) is not dict or set(row) != {'domain', 'recordBindings', 'recoverableKeyCopies'}
                            or row['domain'] != domain or type(row['recordBindings']) is not int
                            or row['recordBindings'] != int(domain == self._target)
                            or type(row['recoverableKeyCopies']) is not int or row['recoverableKeyCopies'] != 0):
                        raise ValueError()
                return value

            def destruction(observed_at):
                value = snapshot_public_json(self._destruction(binding, claim['destructionReceiptDigest']))
                if (type(value) is not dict or set(value) != {
                        'protocol', 'keyBindingDigest', 'tombstoneDigest', 'providerDigest', 'state', 'destroyedAt'}
                        or value['protocol'] != _DESTRUCTION_PROTOCOL or value['keyBindingDigest'] != claim['keyBindingDigest']
                        or value['tombstoneDigest'] != claim['tombstoneDigest'] or value['providerDigest'] != self._provider
                        or value['state'] != 'destroyed' or digest(value) != claim['destructionReceiptDigest']
                        or type(value['destroyedAt']) is not int or not 0 <= value['destroyedAt'] <= observed_at):
                    raise ValueError()
                return value

            now()
            checked = inventory()
            receipt = destruction(checked['observedAt'])
            if inventory() != checked or destruction(checked['observedAt']) != receipt or now() >= checked['expiresAt']:
                raise ValueError()
            return True
        except Exception:
            raise CustodyDenied(_DENIED) from None
