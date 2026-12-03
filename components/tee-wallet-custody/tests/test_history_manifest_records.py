"""Public-data qualification of the anchored manifest and chunk stores."""

import base64
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_history_chunk_records import (
    CALLER, KEY_REF, SCOPE, STREAM, TENANT, Checkpoint, SyntheticCipher,
)
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.common import CustodyDenied
from imortal_custody.history_chunk_records import AnchoredHistoryChunkRecords
from imortal_custody.history_manifest_records import AnchoredHistoryManifestRecords
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.private_records import PrivateRecordCodec, RecordScope


MANIFEST_STREAM = '6' * 64
DENIED = '^PROTECTED_HISTORY_MANIFEST_DENIED_OR_UNCERTAIN$'
WIRE_VECTOR = None


def row(identifier, *, asset='ETH'):
    return dict(id=identifier, type='receive', status='pending', network='base', asset=asset, amount='2',
                direction='in', reference=None, createdAt=1000, updatedAt=1000, origin='external',
                mode='live', amountFormat='display', fees=[])


def build_page(scope, revision, content):
    def canonical(value):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()

    def pin(value):
        return hashlib.sha256(value).hexdigest()

    page = dict(scope, hasMore=False, transactions=content)
    raw = canonical(page)
    page_digest = pin(canonical({'protocol': 'imortal-protected-history-page-v1', 'revision': revision, 'page': page}))
    chunks, chunk_digests = [], []
    for index, offset in enumerate(range(0, len(raw), 32768)):
        piece = raw[offset:offset + 32768]
        ref = pin(canonical({'protocol': 'imortal-protected-history-storage-slot-v1', 'scope': scope,
                             'revision': revision, 'pageDigest': page_digest, 'index': index}))
        chunks.append((ref, {'index': index, 'data': base64.b64encode(piece).decode()}))
        chunk_digests.append(pin(piece))
    return dict(protocol='imortal-protected-history-storage-v1', revision=revision, byteLength=len(raw),
                pageDigest=page_digest, payloadDigest=pin(raw), chunkDigests=chunk_digests), chunks


class ManifestCheckpoint(Checkpoint):
    def read(self, stream):
        assert stream == MANIFEST_STREAM
        return super().read(STREAM)

    def compare_and_swap(self, stream, previous, following):
        assert stream == MANIFEST_STREAM
        return super().compare_and_swap(STREAM, previous, following)


class HistoryManifestRecordsTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory(prefix='history-manifest-')))
        self.chunk_anchor, self.manifest_anchor = Checkpoint(), ManifestCheckpoint()
        self.codec = PrivateRecordCodec(authorizer=self, cipher=SyntheticCipher())
        self.allowed = True
        self.resolutions = []
        self.after_chunk_read = lambda: None
        self.open_stores(bootstrap=True)

    def authorize(self, scope, operation):
        return True

    def open_stores(self, *, bootstrap=False):
        self.chunk_journal = AuthorizationJournal(self.directory / 'chunks.sqlite', stream=STREAM,
                                                  anchor=self.chunk_anchor, bootstrap=bootstrap)
        self.addCleanup(self.chunk_journal.close)
        self.manifest_journal = AuthorizationJournal(self.directory / 'manifests.sqlite', stream=MANIFEST_STREAM,
                                                     anchor=self.manifest_anchor, bootstrap=bootstrap)
        self.addCleanup(self.manifest_journal.close)
        chunks = AnchoredPrivateRecordRepository(journal=self.chunk_journal, codec=self.codec)
        manifests = AnchoredPrivateRecordRepository(journal=self.manifest_journal, codec=self.codec)
        self.chunks = AnchoredHistoryChunkRecords(repository=chunks, resolve_scope=self.resolve_chunk)
        self.port = AnchoredHistoryManifestRecords(repository=manifests, chunks=self.chunks,
                                                   resolve_tenant=self.resolve_tenant, resolve_scope=self.resolve_manifest)

    def resolve_tenant(self, owner, scope, operation):
        self.resolutions.append(operation)
        if not self.allowed:
            raise ValueError()
        return TENANT

    def resolve_manifest(self, owner, scope, slot, revision, operation):
        self.resolve_tenant(owner, scope, operation)
        return RecordScope(TENANT, slot, KEY_REF, revision, 'transaction')

    def resolve_chunk(self, owner, scope, reference, slot, operation):
        if operation == 'read':
            self.after_chunk_read()
        return RecordScope(TENANT, slot, KEY_REF, 1, 'transaction')

    def stage(self, chunks, caller=CALLER, scope=SCOPE):
        for reference, chunk in chunks:
            self.assertTrue(self.chunks.put_immutable(caller, scope, reference, chunk))

    def reopen(self):
        self.chunk_journal.close()
        self.manifest_journal.close()
        self.open_stores()

    def test_exact_checkpoint_and_two_revisions_survive_reopen(self):
        self.assertIsNone(self.port.read_current(CALLER, SCOPE))
        first, chunks = build_page(SCOPE, 1, [row('public-fixture')])
        self.stage(chunks)
        ack = self.port.compare_and_publish(CALLER, SCOPE, None, first)
        self.reopen()
        previous = self.port.read_current(CALLER, SCOPE)
        self.assertEqual(previous, {'manifest': first, 'checkpoint': dict(SCOPE, **ack)})
        next_manifest, chunks = build_page(SCOPE, 2, [])
        self.stage(chunks)
        second = self.port.compare_and_publish(CALLER, SCOPE, previous['checkpoint'], next_manifest)
        self.assertNotEqual(second['checkpointDigest'], ack['checkpointDigest'])
        self.reopen()
        later = self.port.read_current(CALLER, SCOPE)
        self.assertEqual(later, {'manifest': next_manifest, 'checkpoint': dict(SCOPE, **second)})
        self.assertEqual(self.manifest_anchor.current['sequence'], 2)

    def test_partial_revision_does_not_replace_current_manifest(self):
        first, chunks = build_page(SCOPE, 1, [])
        self.stage(chunks)
        ack = self.port.compare_and_publish(CALLER, SCOPE, None, first)
        rows = [dict(row(f'row-{index}'), reference='.' * 256, to='.' * 256, **{'from': '.' * 256})
                for index in range(50)]
        later, chunks = build_page(SCOPE, 2, rows)
        self.assertGreater(len(chunks), 1)
        self.stage(chunks[:1])
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.compare_and_publish(CALLER, SCOPE, dict(SCOPE, **ack), later)
        self.reopen()
        self.assertEqual(self.port.read_current(CALLER, SCOPE)['manifest'], first)
        self.assertEqual(self.manifest_anchor.current['sequence'], 1)

    def test_changed_chunk_is_denied(self):
        manifest, chunks = build_page(SCOPE, 1, [])
        reference, piece = chunks[0]
        self.stage([(reference, dict(piece, data=base64.b64encode(b'changed').decode()))])
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.compare_and_publish(CALLER, SCOPE, None, manifest)
        self.assertIsNone(self.port.read_current(CALLER, SCOPE))
        self.assertEqual(self.manifest_anchor.current['sequence'], 0)

    def test_stale_or_altered_checkpoint_denies_before_chunk_reads(self):
        first, chunks = build_page(SCOPE, 1, [])
        self.stage(chunks)
        ack = self.port.compare_and_publish(CALLER, SCOPE, None, first)
        second, _ = build_page(SCOPE, 2, [])
        self.after_chunk_read = lambda: self.fail('unexpected chunk read')
        for previous in (None, dict(SCOPE, **ack) | {'checkpointDigest': '0' * 64}):
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.port.compare_and_publish(CALLER, SCOPE, previous, second)
        self.assertEqual(self.manifest_anchor.current['sequence'], 1)

    def test_uncertain_anchor_never_reports_success_and_blocks_readback(self):
        manifest, chunks = build_page(SCOPE, 1, [])
        self.stage(chunks)
        self.manifest_anchor.fail = True
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.compare_and_publish(CALLER, SCOPE, None, manifest)
        self.assertEqual(self.manifest_anchor.current['sequence'], 0)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.read_current(CALLER, SCOPE)

    def test_revocation_during_chunk_check_denies_before_manifest_write(self):
        manifest, chunks = build_page(SCOPE, 1, [])
        self.stage(chunks)
        self.after_chunk_read = lambda: setattr(self, 'allowed', False)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.compare_and_publish(CALLER, SCOPE, None, manifest)
        self.assertEqual(self.manifest_anchor.current['sequence'], 0)

    def test_foreign_request_and_active_fields_deny_before_resolver(self):
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.read_current(dict(CALLER, sessionId='different'), SCOPE)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.compare_and_publish(CALLER, SCOPE, None, {'unexpected': True})
        self.assertEqual(self.resolutions, [])

    def test_javascript_frame_uses_the_same_unicode_scope_and_page_digest(self):
        owner = dict(CALLER, accountId='café-🌐')
        scope = dict(SCOPE, accountId=owner['accountId'])
        if WIRE_VECTOR is None:
            manifest, chunks = build_page(scope, 1, [row('unicode', asset='ETH🌐')])
        else:
            manifest, chunks = WIRE_VECTOR['manifest'], WIRE_VECTOR['chunks']
        self.stage(chunks, owner, scope)
        ack = self.port.compare_and_publish(owner, scope, None, manifest)
        self.assertEqual(ack['pageDigest'], manifest['pageDigest'])
        self.assertIsNone(self.port.read_current(CALLER, SCOPE))


if __name__ == '__main__':
    if sys.argv[-1] == '--wire-from-stdin':
        sys.argv.pop()
        WIRE_VECTOR = json.load(sys.stdin)
    unittest.main()
