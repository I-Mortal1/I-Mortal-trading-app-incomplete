"""Unselected logical retirement of one obsolete history chunk."""

from inspect import getattr_static
from types import FunctionType, MethodType

from .common import CustodyDenied, digest, snapshot_public_json
from .history_chunk_records import AnchoredHistoryChunkRecords
from .history_manifest_records import AnchoredHistoryManifestRecords, _CHUNK_BYTES, _chunk_ref, _manifest


_DENIED = 'PROTECTED_HISTORY_CHUNK_RETIREMENT_DENIED_OR_UNCERTAIN'


class ObsoleteHistoryChunkRetirement:
    """Retire only a chunk whose revision is below the anchored current page.

    The host must independently verify retention authorization for the exact
    binding. This is a logical tombstone; ciphertext and any key remain.
    """

    def __init__(self, *, chunks, manifests, authorize):
        try:
            if (type(chunks) is not AnchoredHistoryChunkRecords
                    or type(manifests) is not AnchoredHistoryManifestRecords
                    or getattr_static(manifests, '_chunks') is not chunks
                    or type(authorize) not in (FunctionType, MethodType)):
                raise ValueError()
            self._chunks, self._manifests, self._authorize = chunks, manifests, authorize
            self._read = MethodType(AnchoredHistoryManifestRecords.read_current, manifests)
            self._retire = MethodType(AnchoredHistoryChunkRecords._retire_obsolete, chunks)
            self._check()
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def _check(self):
        if (getattr_static(self._manifests, '_chunks') is not self._chunks
                or getattr_static(self._manifests, 'read_current') is not self._read.__func__
                or getattr_static(self._chunks, '_retire_obsolete') is not self._retire.__func__):
            raise CustodyDenied(_DENIED)

    def retire(self, caller, page_scope, obsolete_manifest, *, index):
        try:
            owner, scope = snapshot_public_json(caller), snapshot_public_json(page_scope)
            obsolete = _manifest(obsolete_manifest)
            if type(index) is not int or not 0 <= index < len(obsolete['chunkDigests']):
                raise ValueError()
            self._check()
            current = self._read(owner, scope)
            if current is None or obsolete['revision'] >= current['checkpoint']['revision']:
                raise ValueError()

            reference = _chunk_ref(scope, obsolete, index)
            chunk_digest = obsolete['chunkDigests'][index]
            size = min(_CHUNK_BYTES, obsolete['byteLength'] - index * _CHUNK_BYTES)
            binding = digest({'protocol': 'imortal-history-chunk-retirement-v1', 'owner': owner, 'scope': scope,
                              'obsolete_manifest': obsolete, 'checkpoint': current['checkpoint'],
                              'index': index, 'reference': reference})

            def require_current():
                self._check()
                if self._authorize(binding) is not True:
                    raise ValueError()
                self._check()
                if self._read(owner, scope) != current:
                    raise ValueError()
                self._check()

            require_current()
            self._retire(owner, scope, reference, index=index, size=size, chunk_digest=chunk_digest,
                         require_current=require_current)
            return {'retired': True, 'erasureComplete': False}
        except Exception:
            raise CustodyDenied(_DENIED) from None
