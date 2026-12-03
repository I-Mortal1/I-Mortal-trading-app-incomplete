"""Public-data tests of the anchored journal, codec and history chunk port."""

import base64
from hashlib import shake_256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.common import CustodyDenied
from imortal_custody.history_chunk_records import AnchoredHistoryChunkRecords
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.private_records import PrivateRecordCodec, RecordScope


CALLER = dict(accountId='account', ownerDeviceId='device', sessionId='session', agentId='agent')
SCOPE = {key: value for key, value in CALLER.items() if key != 'agentId'} | {'page': 1}
REF, STREAM = '1' * 64, '2' * 64
TENANT = '33333333-3333-4333-8333-333333333333'
KEY_REF = '44444444-4444-4444-8444-444444444444'
OTHER_KEY_REF = '55555555-5555-4555-8555-555555555555'
DENIED = '^PROTECTED_HISTORY_CHUNK_DENIED_OR_UNCERTAIN$'


class Checkpoint:
    def __init__(self):
        self.current = {'sequence': 0, 'head': GENESIS}
        self.fail = False

    def read(self, stream):
        assert stream == STREAM
        return dict(self.current)

    def compare_and_swap(self, stream, previous, following):
        assert stream == STREAM
        if self.fail or self.current != previous:
            return False
        self.current = dict(following)
        return True


class SyntheticCipher:
    """An opaque fixture token with an in-memory lookup. No encryption keys."""

    def __init__(self):
        self.fixtures = {}
        self.open_calls = 0

    def seal(self, scope, plaintext, aad):
        frame = shake_256(plaintext + aad).digest(len(plaintext) + 28)
        nonce, token = frame[:12], frame[12:]
        self.fixtures[(aad, nonce, token)] = plaintext
        return nonce, token

    def open(self, scope, nonce, token, aad):
        self.open_calls += 1
        return self.fixtures[(aad, nonce, token)]


def chunk(data=b'public transfer fixture', index=0):
    return {'index': index, 'data': base64.b64encode(data).decode('ascii')}


class HistoryChunkRecordsTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory(prefix='history-chunks-')))
        self.path = directory / 'chunks.sqlite'
        self.anchor = Checkpoint()
        self.cipher = SyntheticCipher()
        self.codec = PrivateRecordCodec(authorizer=self, cipher=self.cipher)
        self.allowed = True
        self.key = KEY_REF
        self.resolutions = []
        self.after_admit = lambda: None
        self.open_store(bootstrap=True)

    def authorize(self, scope, operation):
        return True

    def open_store(self, *, bootstrap=False):
        self.journal = AuthorizationJournal(self.path, stream=STREAM, anchor=self.anchor, bootstrap=bootstrap)
        self.addCleanup(self.journal.close)
        self.repo = AnchoredPrivateRecordRepository(journal=self.journal, codec=self.codec)
        self.port = AnchoredHistoryChunkRecords(repository=self.repo, resolve_scope=self.resolve)

    def resolve(self, owner, scope, reference, slot, operation):
        self.resolutions.append(operation)
        if not self.allowed:
            raise ValueError()
        self.after_admit()
        return RecordScope(TENANT, slot, self.key, 1, 'transaction')

    def test_maximum_chunk_survives_reopen_and_uses_actual_anchored_codec(self):
        value = chunk(b'public fixture' + b'.' * (32768 - len(b'public fixture')), index=7)
        self.assertTrue(self.port.put_immutable(CALLER, SCOPE, REF, value))
        self.journal.close()
        self.open_store()
        self.assertEqual(self.port.read(CALLER, SCOPE, REF), value)
        self.assertNotIn(value['data'].encode('ascii'), self.path.read_bytes())
        self.assertEqual(self.anchor.current['sequence'], 1)

    def test_exact_duplicate_is_idempotent_and_same_slot_substitution_denies(self):
        value = chunk()
        self.assertTrue(self.port.put_immutable(CALLER, SCOPE, REF, value))
        self.assertTrue(self.port.put_immutable(CALLER, SCOPE, REF, value))
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.put_immutable(CALLER, SCOPE, REF, chunk(b'changed public data'))
        self.assertEqual(self.anchor.current['sequence'], 1)
        self.assertEqual(self.port.read(CALLER, SCOPE, REF), value)

    def test_uncertain_anchor_never_reads_back_or_reports_success(self):
        self.anchor.fail = True
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.put_immutable(CALLER, SCOPE, REF, chunk())
        self.assertEqual(self.cipher.open_calls, 0)
        self.assertEqual(self.anchor.current['sequence'], 0)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.read(CALLER, SCOPE, REF)

    def test_scope_and_chunk_checks_run_before_resolver_or_writes(self):
        for scope, reference, value in (
            (dict(SCOPE, sessionId='foreign'), REF, chunk()),
            (SCOPE, 'g' * 64, chunk()),
            (SCOPE, REF, {'index': True, 'data': 'YQ=='}),
            (SCOPE, REF, {'index': 0, 'data': 'YR=='}),
            (SCOPE, REF, chunk(b'.' * 32769)),
        ):
            with self.subTest(scope=scope, reference=reference), self.assertRaisesRegex(CustodyDenied, DENIED):
                self.port.put_immutable(CALLER, scope, reference, value)
        self.assertEqual(self.resolutions, [])
        self.assertEqual(self.anchor.current['sequence'], 0)

    def test_revocation_and_namespace_change_withhold_existing_data(self):
        self.port.put_immutable(CALLER, SCOPE, REF, chunk())
        self.allowed = False
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.read(CALLER, SCOPE, REF)
        self.allowed = True
        self.key = OTHER_KEY_REF
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.read(CALLER, SCOPE, REF)
        self.assertEqual(self.anchor.current['sequence'], 1)

    def test_replaced_repository_method_is_rejected_without_invocation(self):
        reached = []
        self.after_admit = lambda: setattr(self.repo, 'save', lambda *_args, **_kw: reached.append(True))
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.port.put_immutable(CALLER, SCOPE, REF, chunk())
        self.assertEqual(reached, [])
        self.assertEqual(self.anchor.current['sequence'], 0)


if __name__ == '__main__':
    unittest.main()
