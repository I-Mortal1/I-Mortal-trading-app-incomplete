"""Unselected read-only verifier for one retired chunk's cryptographic erasure."""

from inspect import getattr_static
from types import FunctionType, MethodType

from .common import CustodyDenied, digest, snapshot_public_json
from .history_chunk_records import AnchoredHistoryChunkRecords, _is_digest
from .history_manifest_records import _chunk_ref, _manifest


_DENIED = 'PROTECTED_HISTORY_CHUNK_ERASURE_EVIDENCE_DENIED'
_DIGEST_FIELDS = frozenset({
    'ciphertextDigest', 'tombstoneDigest', 'keyBindingDigest',
    'exclusiveInventoryDigest', 'destructionReceiptDigest',
})
_FIELDS = _DIGEST_FIELDS | {'providerState', 'remainingKeyCopies'}


class HistoryChunkErasureEvidence:
    """Check attestable erasure evidence without any key or deletion capability.

    The verifier must independently authenticate the historical binding of the
    original envelope to its exclusive data key, the complete key-copy
    inventory, and terminal destruction. The caller's proof fields are claims.
    """

    def __init__(self, *, chunks, authorize, verify):
        if (type(chunks) is not AnchoredHistoryChunkRecords
                or any(type(port) not in (FunctionType, MethodType) for port in (authorize, verify))):
            raise CustodyDenied(_DENIED)
        self._chunks, self._authorize, self._verify = chunks, authorize, verify
        self._binding = MethodType(AnchoredHistoryChunkRecords._retirement_binding, chunks)
        self._check()

    def _check(self):
        if getattr_static(self._chunks, '_retirement_binding') is not self._binding.__func__:
            raise CustodyDenied(_DENIED)

    def verify_erasure(self, caller, page_scope, obsolete_manifest, *, index, evidence):
        try:
            owner, scope = snapshot_public_json(caller), snapshot_public_json(page_scope)
            retired = _manifest(obsolete_manifest)
            claim = snapshot_public_json(evidence)
            if (type(index) is not int or not 0 <= index < len(retired['chunkDigests'])
                    or type(claim) is not dict or set(claim) != _FIELDS
                    or any(not _is_digest(claim[key]) or claim[key] == '0' * 64 for key in _DIGEST_FIELDS)
                    or claim['providerState'] != 'destroyed'
                    or type(claim['remainingKeyCopies']) is not int or claim['remainingKeyCopies'] != 0):
                raise ValueError()
            reference = _chunk_ref(scope, retired, index)
            binding = digest({'protocol': 'imortal-history-chunk-erasure-evidence-v1',
                              'owner': owner, 'scope': scope, 'reference': reference,
                              'manifest': retired, 'index': index, 'evidence': claim})

            def require_current():
                self._check()
                if self._authorize(binding) is not True:
                    raise ValueError()
                self._check()
                actual = self._binding(owner, scope, reference, claim['ciphertextDigest'])
                if actual != {key: claim[key] for key in ('tombstoneDigest', 'keyBindingDigest')}:
                    raise ValueError()

            require_current()
            if self._verify(binding, dict(claim)) is not True:
                raise ValueError()
            require_current()
            return {'cryptographicErasureVerified': True, 'physicalErasureComplete': False}
        except Exception:
            raise CustodyDenied(_DENIED) from None
