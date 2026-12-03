"""Public-data retirement tests with disposable anchored history journals."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_history_manifest_records as history_fixture
from test_history_chunk_records import CALLER, SCOPE
from imortal_custody.common import CustodyDenied
from imortal_custody.history_chunk_retirement import ObsoleteHistoryChunkRetirement


DENIED = '^PROTECTED_HISTORY_CHUNK_RETIREMENT_DENIED_OR_UNCERTAIN$'


class HistoryChunkRetirementTests(unittest.TestCase):
    def setUp(self):
        fixture = history_fixture.HistoryManifestRecordsTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.actions = []
        self.authorized = lambda: True

        # Both drafts are staged at revision one. Only the second wins.
        self.orphan, chunks = self.stage(1, 'unpublished')
        self.orphan_ref, self.orphan_chunk = chunks[0]
        self.first, chunks = self.stage(1, 'published')
        self.first_ref, _ = chunks[0]
        fixture.port.compare_and_publish(CALLER, SCOPE, None, self.first)

    def stage(self, revision, identifier):
        manifest, pieces = history_fixture.build_page(SCOPE, revision, [history_fixture.row(identifier)])
        self.fixture.stage(pieces)
        return manifest, pieces

    def publish_next(self, revision=2):
        manifest, chunks = self.stage(revision, f'published-{revision}')
        current = self.fixture.port.read_current(CALLER, SCOPE)
        self.fixture.port.compare_and_publish(CALLER, SCOPE, current['checkpoint'], manifest)
        return manifest, chunks[0][0]

    def authorize(self, binding):
        self.actions.append(binding)
        return self.authorized()

    def retire(self, manifest=None, *, caller=CALLER, scope=SCOPE, index=0):
        port = ObsoleteHistoryChunkRetirement(chunks=self.fixture.chunks, manifests=self.fixture.port,
                                              authorize=self.authorize)
        return port.retire(caller, scope, self.orphan if manifest is None else manifest, index=index)

    def test_unpublished_older_chunk_is_retired_and_remains_unreadable_after_reopen(self):
        current, current_ref = self.publish_next()
        result = self.retire()
        self.assertEqual(result, {'retired': True, 'erasureComplete': False})
        self.assertEqual(len(set(self.actions)), 1)
        self.fixture.reopen()
        with self.assertRaises(CustodyDenied):
            self.fixture.chunks.read(CALLER, SCOPE, self.orphan_ref)
        with self.assertRaises(CustodyDenied):
            self.fixture.chunks.put_immutable(CALLER, SCOPE, self.orphan_ref, self.orphan_chunk)
        self.assertEqual(self.fixture.port.read_current(CALLER, SCOPE)['manifest'], current)
        self.assertEqual(self.fixture.chunks.read(CALLER, SCOPE, current_ref)['index'], 0)

    def test_current_same_revision_loser_and_future_revision_are_preserved(self):
        future, _ = self.stage(2, 'still-staging')
        for manifest in (self.first, self.orphan, future):
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.retire(manifest)
        self.assertEqual(self.actions, [])
        self.assertEqual(self.fixture.chunks.read(CALLER, SCOPE, self.orphan_ref), self.orphan_chunk)

    def test_foreign_page_and_invalid_index_never_authorize(self):
        self.publish_next()
        for request in (dict(caller=dict(CALLER, sessionId='foreign')), dict(scope=dict(SCOPE, page=2)),
                        dict(index=True), dict(index=1)):
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.retire(**request)
        self.assertEqual(self.actions, [])

    def test_wrong_chunk_pin_leaves_existing_record_intact(self):
        self.publish_next()
        sequence = self.fixture.chunk_anchor.current['sequence']
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire(dict(self.orphan, chunkDigests=['f' * 64]))
        self.assertEqual(self.fixture.chunk_anchor.current['sequence'], sequence)
        self.assertEqual(self.fixture.chunks.read(CALLER, SCOPE, self.orphan_ref), self.orphan_chunk)

    def test_authorization_lost_before_tombstone_leaves_record_intact(self):
        self.publish_next()
        self.authorized = lambda: len(self.actions) == 1
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire()
        self.assertEqual(self.fixture.chunks.read(CALLER, SCOPE, self.orphan_ref), self.orphan_chunk)

    def test_drifting_manifest_denies_without_retiring_the_selected_chunk(self):
        self.publish_next()
        def advance():
            self.publish_next(3)
            return True

        self.authorized = advance
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire()
        self.assertEqual(self.fixture.chunks.read(CALLER, SCOPE, self.orphan_ref), self.orphan_chunk)

    def test_uncertain_anchor_never_reports_logical_retirement(self):
        current, _ = self.publish_next()
        self.fixture.chunk_anchor.fail = True
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire()
        self.assertEqual(self.fixture.port.read_current(CALLER, SCOPE)['manifest'], current)


if __name__ == '__main__':
    unittest.main()
