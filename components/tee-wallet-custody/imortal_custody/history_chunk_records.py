"""Unselected history chunk port for a dedicated anchored private-record stream."""

import base64
from hashlib import sha256
from inspect import getattr_static
from types import FunctionType, MethodType
from uuid import UUID

from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, digest, snapshot_public_json, strict_json
from .journal import AuthorizationJournal
from .private_records import snapshot_record_scope


_DENIED = 'PROTECTED_HISTORY_CHUNK_DENIED_OR_UNCERTAIN'
_CONFLICT = 'PRIVATE_RECORD_REVISION_CONFLICT'
_OWNER = frozenset({'accountId', 'ownerDeviceId', 'sessionId', 'agentId'})
_SCOPE = frozenset({'accountId', 'ownerDeviceId', 'sessionId', 'page'})


def _identity_text(value):
    return type(value) is str and 0 < len(value) <= 256 and all(
        ord(char) > 32 and ord(char) != 127 for char in value
    )


def _is_digest(value):
    return (type(value) is str and len(value) == 64
            and all(char in '0123456789abcdef' for char in value))


def _chunk(value):
    value = snapshot_public_json(value)
    if type(value) is not dict or set(value) != {'index', 'data'}:
        raise ValueError()
    index, data = value['index'], value['data']
    if (type(index) is not int or not 0 <= index < 8
            or type(data) is not str or not 4 <= len(data) <= 43692):
        raise ValueError()
    raw = base64.b64decode(data, validate=True)
    if not 0 < len(raw) <= 32768 or base64.b64encode(raw).decode('ascii') != data:
        raise ValueError()
    return value


class AnchoredHistoryChunkRecords:
    """Immutable chunk records; publication of the manifest is a separate port.

    The protected resolver authorizes each operation and returns the tenant and
    data-key references for the requested slot. The repository and codec retain
    their own independent authorization and anchoring checks.
    """

    def __init__(self, *, repository, resolve_scope):
        if (type(repository) is not AnchoredPrivateRecordRepository
                or type(resolve_scope) not in (FunctionType, MethodType)):
            raise CustodyDenied(_DENIED)
        self._repository = repository
        self._resolve_scope = resolve_scope
        self._journal, self._codec = repository.journal, repository.codec
        self._save, self._read, self._tombstone = repository.save, repository.read, repository.tombstone
        self._check_methods()

    def _check_methods(self):
        repository = self._repository
        if (getattr_static(repository, 'save') is not self._save.__func__
                or getattr_static(repository, 'read') is not self._read.__func__
                or getattr_static(repository, 'tombstone') is not self._tombstone.__func__
                or getattr_static(repository, 'journal') is not self._journal
                or getattr_static(repository, 'codec') is not self._codec):
            raise CustodyDenied(_DENIED)

    def _request(self, caller, page_scope, reference):
        owner = snapshot_public_json(caller)
        scope = snapshot_public_json(page_scope)
        if (type(owner) is not dict or set(owner) != _OWNER
                or not all(_identity_text(field) for field in owner.values())
                or type(scope) is not dict or set(scope) != _SCOPE
                or any(scope[key] != owner[key] for key in _SCOPE - {'page'})
                or type(scope['page']) is not int or not 1 <= scope['page'] <= 1000
                or not _is_digest(reference)):
            raise ValueError()
        # The existing repository accepts opaque UUID slots. The complete
        # digest and exact scope remain inside the authenticated record.
        slot = str(UUID(hex=digest({
            'protocol': 'imortal-protected-history-chunk-record-v1',
            'scope': scope, 'reference': reference,
        })[:32]))
        self._check_methods()
        return owner, scope, slot

    def _admit(self, owner, scope, reference, slot, operation):
        resolved = snapshot_record_scope(self._resolve_scope(
            dict(owner), dict(scope), reference, slot, operation,
        ))
        if resolved.record_ref != slot or resolved.revision != 1 or resolved.purpose != 'transaction':
            raise CustodyDenied(_DENIED)
        self._check_methods()
        return resolved

    def _read_chunk(self, record_scope, scope, reference):
        self._check_methods()
        record = snapshot_public_json(self._read(record_scope))
        if (type(record) is not dict or set(record) != {'scope', 'reference', 'chunk'}
                or record['scope'] != scope or record['reference'] != reference):
            raise CustodyDenied(_DENIED)
        return _chunk(record['chunk'])

    def put_immutable(self, caller, page_scope, reference, chunk):
        try:
            owner, scope, slot = self._request(caller, page_scope, reference)
            expected = _chunk(chunk)
            record_scope = self._admit(owner, scope, reference, slot, 'put')
            try:
                self._save(record_scope, {'scope': scope, 'reference': reference, 'chunk': expected},
                           previous_revision=0)
            except CustodyDenied as error:
                if error.args != (_CONFLICT,):
                    raise
                # A definite conflict can be an identical immutable retry.
                # An uncertain append never follows this readback path.
            if (self._read_chunk(record_scope, scope, reference) != expected
                    or self._admit(owner, scope, reference, slot, 'put') != record_scope):
                raise CustodyDenied(_DENIED)
            return True
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def read(self, caller, page_scope, reference):
        try:
            owner, scope, slot = self._request(caller, page_scope, reference)
            record_scope = self._admit(owner, scope, reference, slot, 'read')
            result = self._read_chunk(record_scope, scope, reference)
            if self._admit(owner, scope, reference, slot, 'read') != record_scope:
                raise CustodyDenied(_DENIED)
            return result
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def _retire_obsolete(self, caller, page_scope, reference, *, index, size, chunk_digest, require_current):
        """Internal only. The caller must fence retirement with the live manifest."""
        owner, scope, slot = self._request(caller, page_scope, reference)
        record_scope = self._admit(owner, scope, reference, slot, 'retire')
        value = self._read_chunk(record_scope, scope, reference)
        raw = base64.b64decode(value['data'], validate=True)
        if value['index'] != index or len(raw) != size or sha256(raw).hexdigest() != chunk_digest:
            raise CustodyDenied(_DENIED)
        require_current()
        if self._admit(owner, scope, reference, slot, 'retire') != record_scope:
            raise CustodyDenied(_DENIED)
        result = self._tombstone(record_scope)
        if result != {'record_ref': record_scope.record_ref, 'logically_deleted': True, 'erasure_complete': False}:
            raise CustodyDenied(_DENIED)
        self._check_methods()
        require_current()

    def _retirement_binding(self, caller, page_scope, reference, ciphertext_digest):
        """Check the anchored tombstone and original opaque DEK metadata."""
        owner, scope, slot = self._request(caller, page_scope, reference)
        if not _is_digest(ciphertext_digest) or ciphertext_digest == '0' * 64:
            raise CustodyDenied(_DENIED)
        record_scope = self._admit(owner, scope, reference, slot, 'erasure-evidence')
        record_id = digest({'protocol': 'imortal-private-record-slot-v1',
                            'tenant_ref': record_scope.tenant_ref, 'record_ref': record_scope.record_ref})
        tombstone = digest({'tombstone': record_id, 'previous': ciphertext_digest})
        expected = {'request_id': record_id, 'request_digest': tombstone,
                    'state': 'private-record-deleted', 'revision': 2}
        journal = self._journal
        read = AuthorizationJournal._current
        capture = AuthorizationJournal._capture_resources
        if (type(journal) is not AuthorizationJournal or getattr_static(journal, '_current') is not read
                or getattr_static(journal, '_capture_resources') is not capture):
            raise CustodyDenied(_DENIED)
        db, _, _, bound = capture(journal)
        sequence, head, state = read(journal)
        if state.get(record_id) != expected:
            raise CustodyDenied(_DENIED)
        # The tombstone commits to the original encrypted envelope. Read one
        # bounded historical candidate, then verify that commitment. Any
        # other envelope using the same key reference makes it ineligible.
        bound()
        rows = db.execute(
            """SELECT CASE WHEN length(payload) <= 131072 THEN payload END FROM events
               WHERE json_extract(payload,'$.state') = 'private-record'
                 AND (json_extract(payload,'$.request_id') = ?
                      OR json_extract(payload,'$.envelope.key_ref') = ?)
               LIMIT 2""",
            (record_id, record_scope.key_ref),
        ).fetchall()
        bound()
        if len(rows) != 1 or type(rows[0][0]) is not str:
            raise CustodyDenied(_DENIED)
        prior = strict_json(rows[0][0])
        envelope = prior.get('envelope') if type(prior) is dict else None
        fields = ('tenant_ref', 'record_ref', 'key_ref', 'revision')
        if (type(envelope) is not dict or set(envelope) != {*fields, 'format', 'nonce', 'ciphertext'}
                or type(envelope['format']) is not int or envelope['format'] != 1
                or prior != {'request_id': record_id, 'request_digest': ciphertext_digest,
                             'state': 'private-record', 'revision': 1, 'envelope': envelope}
                or digest(envelope) != ciphertext_digest
                or any(type(envelope[name]) is not type(getattr(record_scope, name))
                       or envelope[name] != getattr(record_scope, name) for name in fields)
                or self._admit(owner, scope, reference, slot, 'erasure-evidence') != record_scope
                or getattr_static(journal, '_current') is not read):
            raise CustodyDenied(_DENIED)
        latest_sequence, latest_head, latest = read(journal)
        if (latest_sequence, latest_head) != (sequence, head) or latest.get(record_id) != expected:
            raise CustodyDenied(_DENIED)
        bound()
        self._check_methods()
        return {
            'tombstoneDigest': tombstone,
            'keyBindingDigest': digest({'protocol': 'imortal-history-chunk-dek-binding-v1',
                                        'tenant_ref': record_scope.tenant_ref, 'record_ref': record_scope.record_ref,
                                        'key_ref': record_scope.key_ref, 'revision': record_scope.revision,
                                        'envelope_digest': ciphertext_digest}),
        }
