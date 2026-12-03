"""Exercise exact guarded writer methods against public effect doubles."""
import ast
from dataclasses import asdict, dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from imortal_custody import authentication_login_currentness as currentness
from imortal_custody.authentication_login_write_guard import InitialLoginWriteGuard
from imortal_custody.common import CustodyDenied, digest, hex_digest, snapshot_public_json
import test_authentication_login_currentness as receipt_fixture
import test_authentication_login_write_revalidation as revalidation_fixture


MODULES = Path(__file__).resolve().parents[1] / 'imortal_custody'


def methods(file, class_name, method_names):
    path = MODULES / file
    tree = ast.parse(path.read_bytes(), filename=str(path))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name)
    selected = [node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name in method_names]
    if {node.name for node in selected} != set(method_names) or any(node.decorator_list for node in selected):
        raise AssertionError('Unexpected method inventory')
    namespace = {'InitialLoginWriteGuard': InitialLoginWriteGuard, 'CustodyDenied': CustodyDenied,
                 'digest': digest, 'hex_digest': hex_digest, 'asdict': asdict,
                 'snapshot_public_json': snapshot_public_json}
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), 'exec'), namespace)
    return {name: namespace[name] for name in method_names}


@dataclass(frozen=True)
class Subject:
    account_ref: str
    device_ref: str
    session_ref: str
    grant_ref: str


@dataclass(frozen=True)
class State:
    binding: Subject
    revision: int = 1
    revoked: bool = False


@dataclass(frozen=True)
class RecordScope:
    record_ref: str


class GuardedPersistenceTests(TestCase):
    def make_writer(self, sql):
        self.fixture = revalidation_fixture.SessionWriteRevalidationTests()
        self.fixture.setUp()
        prepared = self.fixture.fixture
        self.state = State(Subject(**prepared.login['subject']))
        self.operation = prepared.operation
        self.plan = prepared.plan
        scope = RecordScope('00000000-0000-0000-0000-000000000001')
        account = {'public_fixture': 'account'}
        if sql:
            self.plan = self.plan | {'protocol': 'imortal-sql-session-write-v1', 'subject_digest': digest(prepared.login['subject']),
                                    'scope': asdict(scope), 'account_commit_digest': digest(account), 'account_revision': 1,
                                    'policy_digest': '24' * 32, 'maximum_sessions': 5}
        binding = prepared.bind_plan(self.plan)
        self.guard = InitialLoginWriteGuard(binding, prepared.evidence, prepared.key, prepared.login,
                                           receipt_fixture.REGISTRY, receipt_fixture.TRUST, lambda: 1001,
                                           self.fixture.reader)
        store_class = 'ProtectedSqlSessionStore' if sql else 'ProtectedSessionStore'
        functions = methods('session_sql_store.py' if sql else 'session_store.py', store_class,
                            ('save', 'save_initial_login', '_save'))
        writer = type('WriterFixture', (), functions)()
        rows = {}

        def append(build):
            event = build(rows)
            rows[event['request_id']] = event

        writer.authority = Mock()
        writer.authority.consume.return_value = {'request_id': self.operation['request_id']}
        writer.journal = SimpleNamespace(_append=Mock(side_effect=append), current=rows.get)
        writer.repository = Mock()
        writer.repository.save.return_value = {'record_ref': scope.record_ref, 'revision': 1, 'envelope_digest': '25' * 32}
        writer.repository.verify_committed_write.return_value = True
        writer.codec = Mock()
        writer.codec.seal.return_value = {'public_fixture': 'sealed'}
        writer.subject = prepared.login['subject']
        writer.account_scope = SimpleNamespace(revision=1)
        writer.policy, writer.maximum_sessions = object(), 5
        writer.write_plan = Mock(return_value=self.plan)
        writer._account = lambda: account
        writer._load = Mock(return_value=(None, None))
        writer.slot = lambda ref: ref
        writer._scope = lambda *_: scope
        writer._event = rows.get
        writer._now = lambda: 1001
        return writer, rows

    def save(self, writer, **changes):
        args = {'state': self.state, 'intent_ref': self.plan['intent_ref'], 'challenge': self.operation,
                'root_receipt': {}, 'guard': self.guard}
        return writer.save_initial_login(**(args | changes))

    def test_initial_issuer_denies_without_exact_guard_before_reading_inputs(self):
        persist = methods('initial_session.py', 'ProtectedInitialSession', ('persist',))['persist']
        issuer = SimpleNamespace(close=Mock(), describe_write=Mock())
        with self.assertRaisesRegex(CustodyDenied, '^INITIAL_SESSION_PERSISTENCE_DENIED_OR_UNCERTAIN$'):
            persist(issuer, intent_ref=None, challenge=object(), root_receipt=object())
        issuer.describe_write.assert_not_called()
        issuer.close.assert_called_once()

    def test_wrong_guard_denies_both_writers_before_any_effect(self):
        for sql in (False, True):
            with self.subTest(sql=sql):
                writer, rows = self.make_writer(sql)
                with self.assertRaises(CustodyDenied):
                    self.save(writer, guard=object())
                writer.write_plan.assert_not_called()
                writer.authority.consume.assert_not_called()
                self.assertEqual(rows, {})

    def test_invalid_receipt_denies_before_consuming_root_authorization(self):
        for sql in (False, True):
            with self.subTest(sql=sql):
                writer, rows = self.make_writer(sql)
                with self.assertRaises(CustodyDenied):
                    self.save(writer)
                self.fixture.reader.assert_called_once()
                writer.authority.consume.assert_not_called()
                self.assertEqual(rows, {})

    def test_late_denial_stops_journal_commit_and_sql_save(self):
        for sql, fail_at in ((False, 4), (True, 5)):
            with self.subTest(sql=sql):
                writer, rows = self.make_writer(sql)

                def read(request):
                    changes = {'status': 'revoked'} if self.fixture.reader.call_count == fail_at else {}
                    return self.fixture.receipt(request, **changes)

                self.fixture.reader.side_effect = read
                with patch.object(currentness, '_verify'), self.assertRaises(CustodyDenied):
                    self.save(writer)
                self.assertEqual(self.fixture.reader.call_count, fail_at)
                writer.authority.consume.assert_called_once()
                writer.repository.save.assert_not_called()
                self.assertEqual([row['state'] for row in rows.values()], ['sql-session-pending'] if sql else [])
                writer.authority.finish.assert_called_once_with({'request_id': self.operation['request_id']})

    def test_current_receipts_preserve_each_durable_writer_sequence(self):
        for sql in (False, True):
            with self.subTest(sql=sql):
                writer, rows = self.make_writer(sql)
                with patch.object(currentness, '_verify'):
                    result = self.save(writer)
                self.assertFalse(result['session_issued'])
                self.assertFalse(result['can_transact'])
                self.assertEqual([row['state'] for row in rows.values()], ['sql-session-committed' if sql else 'login-session'])
                self.assertGreaterEqual(self.fixture.reader.call_count, 5)
                writer.authority.finish.assert_called_once()
