"""Public-data evidence tests. No key destruction or provider invocation."""

from pathlib import Path
import sys
import unittest
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_history_chunk_retirement as retirement_fixture
from test_history_chunk_records import CALLER, SCOPE, TENANT
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.history_chunk_erasure_evidence import HistoryChunkErasureEvidence
from imortal_custody.history_chunk_records import AnchoredHistoryChunkRecords
from imortal_custody.history_manifest_records import AnchoredHistoryManifestRecords
from imortal_custody.private_records import RecordScope


DENIED = '^PROTECTED_HISTORY_CHUNK_ERASURE_EVIDENCE_DENIED$'


class HistoryChunkErasureEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = retirement_fixture.HistoryChunkRetirementTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        # The target uses a separate opaque DEK reference. The fixture
        # never allocates or reads key bytes.
        self.replacement_key = None

        def resolve(owner, scope, reference, slot, operation):
            key = self.replacement_key or str(UUID(hex=digest({'record-slot': slot})[:32]))
            return RecordScope(TENANT, slot, key, 1, 'transaction')

        backend = self.fixture.fixture
        base = backend.chunks
        chunks = AnchoredHistoryChunkRecords(repository=base._repository, resolve_scope=resolve)
        repository = backend.port._repository
        backend.chunks = chunks
        backend.resolve_chunk = resolve
        backend.port = AnchoredHistoryManifestRecords(repository=repository, chunks=chunks,
                                                       resolve_tenant=backend.resolve_tenant,
                                                       resolve_scope=backend.resolve_manifest)
        # Create a new candidate under the isolated per-record binding.
        self.fixture.orphan, pieces = self.fixture.stage(2, 'erasure-target')
        self.fixture.orphan_ref, self.fixture.orphan_chunk = pieces[0]
        self.fixture.publish_next(2)
        self.fixture.publish_next(3)
        _, _, slot = chunks._request(CALLER, SCOPE, self.fixture.orphan_ref)
        record_scope = resolve(CALLER, SCOPE, self.fixture.orphan_ref, slot, 'retire')
        record_id = digest({'protocol': 'imortal-private-record-slot-v1',
                            'tenant_ref': TENANT, 'record_ref': slot})
        source_digest = backend.chunk_journal.current(record_id)['request_digest']
        self.record_slot = slot
        self.original_key = record_scope.key_ref
        self.claim = {
            'ciphertextDigest': source_digest,
            'tombstoneDigest': digest({'tombstone': record_id, 'previous': source_digest}),
            'keyBindingDigest': digest({'protocol': 'imortal-history-chunk-dek-binding-v1',
                                        'tenant_ref': TENANT, 'record_ref': slot, 'key_ref': record_scope.key_ref,
                                        'revision': 1, 'envelope_digest': source_digest}),
            'exclusiveInventoryDigest': 'a' * 64, 'destructionReceiptDigest': 'b' * 64,
            'providerState': 'destroyed', 'remainingKeyCopies': 0,
        }
        self.verifications = []
        self.authorize = lambda _: True
        self.verifier = lambda binding, claim: claim == self.claim

    def backend(self):
        return self.fixture.fixture

    def verify(self, claim=None):
        def independent(binding, value):
            self.verifications.append(binding)
            return self.verifier(binding, value)

        port = HistoryChunkErasureEvidence(chunks=self.backend().chunks, authorize=self.authorize, verify=independent)
        return port.verify_erasure(CALLER, SCOPE, self.fixture.orphan, index=0,
                                   evidence=self.claim if claim is None else claim)

    def test_exact_terminal_proof_after_tombstone_and_reopen(self):
        self.fixture.retire()
        backend = self.backend()
        backend.reopen()
        before = backend.chunk_anchor.current['sequence']
        codec_reads = backend.codec.cipher.open_calls
        self.assertEqual(self.verify(), {'cryptographicErasureVerified': True, 'physicalErasureComplete': False})
        self.assertEqual(backend.chunk_anchor.current['sequence'], before)
        self.assertEqual(backend.codec.cipher.open_calls, codec_reads)

    def test_no_tombstone_denies_before_verifier(self):
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify()
        self.assertEqual(self.verifications, [])

    def test_scheduled_disabled_and_remaining_copies_deny(self):
        self.fixture.retire()
        for change in (dict(providerState='scheduled'), dict(providerState='disabled'),
                       dict(remainingKeyCopies=1), dict(remainingKeyCopies=False)):
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.verify(self.claim | change)
        self.assertEqual(self.verifications, [])

    def test_substituted_envelope_tombstone_and_key_binding_deny(self):
        self.fixture.retire()
        for name in ('ciphertextDigest', 'tombstoneDigest', 'keyBindingDigest'):
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.verify(self.claim | {name: 'f' * 64})
        self.assertEqual(self.verifications, [])

    def test_wrong_inventory_or_receipt_needs_independent_proof(self):
        self.fixture.retire()
        for field in ('exclusiveInventoryDigest', 'destructionReceiptDigest'):
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.verify(self.claim | {field: 'f' * 64})
        self.assertEqual(len(set(self.verifications)), 2)

    def test_authorization_and_anchor_drift_withhold_result_after_verification(self):
        self.fixture.retire()
        self.authorize = lambda _: not self.verifications
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify()
        self.assertEqual(len(self.verifications), 1)
        self.authorize = lambda _: True

        def drift(binding, claim):
            self.backend().chunk_anchor.current['head'] = 'f' * 64
            return True

        self.verifier = drift
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify()
        self.assertEqual(len(self.verifications), 2)

    def test_new_resolver_key_cannot_replace_the_original_envelope_binding(self):
        self.fixture.retire()
        self.replacement_key = '77777777-7777-4777-8777-777777777777'
        self.verifier = lambda *_: True
        substituted = self.claim | {'keyBindingDigest': digest({
            'protocol': 'imortal-history-chunk-dek-binding-v1', 'tenant_ref': TENANT,
            'record_ref': self.record_slot, 'key_ref': self.replacement_key, 'revision': 1,
            'envelope_digest': self.claim['ciphertextDigest'],
        })}
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify(substituted)
        self.assertEqual(self.verifications, [])

    def stage_duplicate_key(self, *, retire=False):
        self.replacement_key = self.original_key
        try:
            duplicate, _ = self.fixture.stage(2, 'second-record-same-key')
            if retire:
                self.fixture.retire(duplicate)
        finally:
            self.replacement_key = None

    def test_another_live_record_using_the_same_key_denies_before_verification(self):
        self.fixture.retire()
        self.stage_duplicate_key()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify()
        self.assertEqual(self.verifications, [])

    def test_historical_reuse_still_denies_after_other_record_is_retired(self):
        self.fixture.retire()
        self.stage_duplicate_key(retire=True)
        self.backend().reopen()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify()
        self.assertEqual(self.verifications, [])

    def test_reuse_detected_after_independent_verification_withholds_result(self):
        self.fixture.retire()

        def verify_then_reuse(binding, claim):
            self.stage_duplicate_key()
            return True

        self.verifier = verify_then_reuse
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify()
        self.assertEqual(len(self.verifications), 1)


if __name__ == '__main__':
    unittest.main()
