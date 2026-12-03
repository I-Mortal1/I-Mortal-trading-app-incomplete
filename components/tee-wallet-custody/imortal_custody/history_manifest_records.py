"""Unselected history manifest CAS over a dedicated anchored record stream."""

import base64
from hashlib import sha256
from inspect import getattr_static
import json
from types import FunctionType, MethodType
from uuid import UUID

from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, digest, snapshot_public_json, strict_json
from .history_chunk_records import AnchoredHistoryChunkRecords, _identity_text
from .journal import AuthorizationJournal
from .private_records import snapshot_record_scope


_DENIED = 'PROTECTED_HISTORY_MANIFEST_DENIED_OR_UNCERTAIN'
_PROTOCOL = 'imortal-protected-history-storage-v1'
_PAGE_PROTOCOL = 'imortal-protected-history-page-v1'
_SLOT_PROTOCOL = 'imortal-protected-history-storage-slot-v1'
_SCOPE_KEYS = ('accountId', 'ownerDeviceId', 'sessionId')
_MAX_REVISION = 2**53 - 1
_CHUNK_BYTES = 32768
_MAX_CHUNKS = 8
_ROW_FIELDS = frozenset({
    'id', 'type', 'status', 'network', 'asset', 'amount', 'direction', 'reference',
    'createdAt', 'updatedAt', 'counterAsset', 'counterAmount', 'origin', 'venue',
    'from', 'to', 'amountFormat', 'fees', 'mode', 'chainSettlement',
    'tokenContract', 'counterTokenContract',
})


def _sha(data):
    return sha256(data).hexdigest()


def _is_digest(value):
    return (type(value) is str and len(value) == 64
            and all(char in '0123456789abcdef' for char in value))


def _wire(value):
    # The history wire uses fixed ASCII property names, safe integers, and
    # JavaScript's UTF-8 string representation. Unpaired surrogates stay escaped.
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'),
                      allow_nan=False).encode('utf-8', 'backslashreplace')


def _manifest(value):
    value = snapshot_public_json(value)
    if (type(value) is not dict
            or set(value) != {'protocol', 'revision', 'byteLength', 'chunkDigests', 'pageDigest', 'payloadDigest'}
            or value['protocol'] != _PROTOCOL
            or type(value['revision']) is not int or not 1 <= value['revision'] <= _MAX_REVISION
            or type(value['byteLength']) is not int or not 1 <= value['byteLength'] <= _CHUNK_BYTES * _MAX_CHUNKS
            or type(value['chunkDigests']) is not list
            or len(value['chunkDigests']) != (value['byteLength'] + _CHUNK_BYTES - 1) // _CHUNK_BYTES
            or not all(_is_digest(item) for item in value['chunkDigests'])
            or not _is_digest(value['pageDigest']) or not _is_digest(value['payloadDigest'])):
        raise ValueError()
    return value


def _chunk_ref(scope, manifest, index):
    return _sha(_wire({
        'protocol': _SLOT_PROTOCOL, 'scope': scope, 'revision': manifest['revision'],
        'pageDigest': manifest['pageDigest'], 'index': index,
    }))


class AnchoredHistoryManifestRecords:
    """Commit a manifest only for a complete immutable page.

    The native host independently admits tenant metadata and each record scope.
    An ambiguous journal append is returned as uncertain, with no automatic retry.
    """

    def __init__(self, *, repository, chunks, resolve_tenant, resolve_scope):
        if (type(repository) is not AnchoredPrivateRecordRepository
                or type(chunks) is not AnchoredHistoryChunkRecords
                or any(type(method) not in (FunctionType, MethodType)
                       for method in (resolve_tenant, resolve_scope))):
            raise CustodyDenied(_DENIED)
        journal = getattr_static(repository, 'journal')
        chunk_journal = getattr_static(chunks, '_journal')
        if (type(journal) is not AuthorizationJournal or type(chunk_journal) is not AuthorizationJournal
                or journal is chunk_journal or journal.stream == chunk_journal.stream):
            raise CustodyDenied(_DENIED)
        self._repository, self._chunks = repository, chunks
        self._journal, self._codec, self._stream = journal, getattr_static(repository, 'codec'), journal.stream
        self._chunk_journal, self._chunk_stream = chunk_journal, chunk_journal.stream
        self._resolve_tenant, self._resolve_scope = resolve_tenant, resolve_scope
        self._read = MethodType(AnchoredPrivateRecordRepository.read, repository)
        self._save = MethodType(AnchoredPrivateRecordRepository.save, repository)
        self._current = MethodType(AuthorizationJournal.current, journal)
        self._read_chunk = MethodType(AnchoredHistoryChunkRecords.read, chunks)
        self._check_methods()

    def _check_methods(self):
        if (getattr_static(self._repository, 'journal') is not self._journal
                or getattr_static(self._repository, 'codec') is not self._codec
                or getattr_static(self._repository, 'read') is not self._read.__func__
                or getattr_static(self._repository, 'save') is not self._save.__func__
                or getattr_static(self._journal, 'current') is not self._current.__func__
                or getattr_static(self._journal, 'stream') != self._stream
                or getattr_static(self._chunks, 'read') is not self._read_chunk.__func__
                or getattr_static(self._chunks, '_journal') is not self._chunk_journal
                or getattr_static(self._chunk_journal, 'stream') != self._chunk_stream):
            raise CustodyDenied(_DENIED)

    def _request(self, caller, page_scope):
        owner, scope = snapshot_public_json(caller), snapshot_public_json(page_scope)
        if (type(owner) is not dict or set(owner) != {*_SCOPE_KEYS, 'agentId'}
                or not all(_identity_text(field) for field in owner.values())
                or type(scope) is not dict or set(scope) != {*_SCOPE_KEYS, 'page'}
                or any(scope[key] != owner[key] for key in _SCOPE_KEYS)
                or type(scope['page']) is not int or not 1 <= scope['page'] <= 1000):
            raise ValueError()
        slot = str(UUID(hex=digest({'protocol': 'imortal-history-manifest-record-v1', 'scope': scope})[:32]))
        self._check_methods()
        return owner, scope, slot

    def _metadata(self, owner, scope, slot, operation):
        tenant = self._resolve_tenant(dict(owner), dict(scope), operation)
        if type(tenant) is not str or len(tenant) != 36 or str(UUID(tenant)) != tenant:
            raise ValueError()
        self._check_methods()
        record_id = digest({'protocol': 'imortal-private-record-slot-v1',
                            'tenant_ref': tenant, 'record_ref': slot})
        return tenant, record_id

    def _record_scope(self, owner, scope, slot, tenant, revision, operation):
        result = snapshot_record_scope(self._resolve_scope(
            dict(owner), dict(scope), slot, revision, operation,
        ))
        if (result.tenant_ref != tenant or result.record_ref != slot
                or result.revision != revision or result.purpose != 'transaction'):
            raise ValueError()
        self._check_methods()
        return result

    def _read_state(self, owner, scope, slot, metadata):
        tenant, record_id = metadata
        self._check_methods()
        event = self._current(record_id)
        if event is None:
            return None
        revision = event.get('revision')
        if (event.get('state') != 'private-record' or not _is_digest(event.get('request_digest'))
                or type(revision) is not int or not 1 <= revision <= _MAX_REVISION):
            raise ValueError()
        record_scope = self._record_scope(owner, scope, slot, tenant, revision, 'read')
        stored = snapshot_public_json(self._read(record_scope))
        if (type(stored) is not dict or set(stored) != {'scope', 'manifest'} or stored['scope'] != scope):
            raise ValueError()
        manifest = _manifest(stored['manifest'])
        if (manifest['revision'] != revision
                or self._record_scope(owner, scope, slot, tenant, revision, 'read') != record_scope
                or self._current(record_id) != event):
            raise ValueError()
        proof = digest({'protocol': 'imortal-history-anchored-manifest-v1', 'stream': self._stream,
                        'record_id': record_id, 'revision': revision, 'record_digest': event['request_digest']})
        return {'checkpoint': dict(scope, checkpointDigest=proof, revision=revision,
                                   pageDigest=manifest['pageDigest']), 'manifest': manifest}

    def _verify_chunks(self, owner, scope, manifest):
        pieces = []
        for index, pin in enumerate(manifest['chunkDigests']):
            reference = _chunk_ref(scope, manifest, index)
            self._check_methods()
            piece = self._read_chunk(owner, scope, reference)
            raw = base64.b64decode(piece['data'], validate=True)
            size = min(_CHUNK_BYTES, manifest['byteLength'] - index * _CHUNK_BYTES)
            if piece['index'] != index or len(raw) != size or _sha(raw) != pin:
                raise ValueError()
            pieces.append(raw)
        raw = b''.join(pieces)
        page = snapshot_public_json(strict_json(raw.decode('utf-8')))
        if (type(page) is not dict or set(page) != {*scope, 'hasMore', 'transactions'}
                or any(type(page[key]) is not type(value) or page[key] != value for key, value in scope.items())
                or type(page['hasMore']) is not bool or type(page['transactions']) is not list
                or len(page['transactions']) > 50
                or (page['hasMore'] and (scope['page'] == 1000 or len(page['transactions']) != 50))
                or _wire(page) != raw or _sha(raw) != manifest['payloadDigest']
                or _sha(_wire({'protocol': _PAGE_PROTOCOL, 'revision': manifest['revision'],
                               'page': page})) != manifest['pageDigest']):
            raise ValueError()
        # The JS publisher and reader still validate transaction semantics.
        ids = set()
        for row in page['transactions']:
            if (type(row) is not dict or not row.keys() <= _ROW_FIELDS
                    or type(row.get('id')) is not str or not 1 <= len(row['id']) <= 160
                    or row['id'] in ids):
                raise ValueError()
            ids.add(row['id'])

    def read_current(self, caller, page_scope):
        try:
            owner, scope, slot = self._request(caller, page_scope)
            metadata = self._metadata(owner, scope, slot, 'read')
            result = self._read_state(owner, scope, slot, metadata)
            if self._metadata(owner, scope, slot, 'read') != metadata:
                raise ValueError()
            return result
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def compare_and_publish(self, caller, page_scope, expected, manifest):
        try:
            owner, scope, slot = self._request(caller, page_scope)
            expected, manifest = snapshot_public_json(expected), _manifest(manifest)
            metadata = self._metadata(owner, scope, slot, 'publish')
            previous = self._read_state(owner, scope, slot, metadata)
            checkpoint = previous['checkpoint'] if previous is not None else None
            previous_revision = checkpoint['revision'] if checkpoint is not None else 0
            revision = manifest['revision']
            if (expected is not None and type(expected) is not dict
                    or _wire(checkpoint) != _wire(expected) or revision != previous_revision + 1):
                raise ValueError()
            self._verify_chunks(owner, scope, manifest)
            if self._metadata(owner, scope, slot, 'publish') != metadata:
                raise ValueError()
            record_scope = self._record_scope(owner, scope, slot, metadata[0], revision, 'publish')
            self._save(record_scope, {'scope': scope, 'manifest': manifest}, previous_revision=previous_revision)
            committed = self._read_state(owner, scope, slot, metadata)
            if (committed is None or committed['manifest'] != manifest
                    or self._metadata(owner, scope, slot, 'publish') != metadata
                    or self._record_scope(owner, scope, slot, metadata[0], revision, 'publish') != record_scope):
                raise ValueError()
            return {key: committed['checkpoint'][key] for key in ('checkpointDigest', 'pageDigest', 'revision')}
        except Exception:
            raise CustodyDenied(_DENIED) from None
