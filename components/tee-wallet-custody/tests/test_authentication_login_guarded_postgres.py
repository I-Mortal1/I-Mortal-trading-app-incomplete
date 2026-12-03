"""Guard the actual session SQL transaction in a disposable cluster."""
import base64
from dataclasses import replace
import hashlib
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID

from imortal_custody import authentication_login_currentness as currentness
from imortal_custody.auth_postgres import AuthCiphertextPostgresRepository
from imortal_custody.authentication_login_replay import describe_initial_login_reservation
from imortal_custody.common import CustodyDenied
from imortal_custody.private_records import RecordScope
from imortal_custody.session_policy import SessionBinding, SessionPolicy, create_state
from imortal_custody.session_postgres import SessionCiphertextPostgresRepository
from imortal_custody.session_sql_store import ProtectedSqlSessionStore
import test_authentication_login_guarded_persistence as writer_fixture
import test_authentication_login_journal as journal_fixture


def ref(number):
    return str(UUID(int=number))


class PublicEnvelopeCodec:
    """Fixed public bytes exercise ciphertext storage without cryptography."""

    def _authorize(self, scope, action):
        if type(scope) is not RecordScope or action != 'seal':
            raise CustodyDenied('FIXTURE_CODEC_SCOPE_DENIED')

    def seal(self, scope, _state):
        self._authorize(scope, 'seal')
        nonce = hashlib.sha256(scope.record_ref.encode('ascii')).digest()[:12]
        return {'format': 1, 'tenant_ref': scope.tenant_ref, 'record_ref': scope.record_ref,
                'key_ref': scope.key_ref, 'revision': scope.revision,
                'nonce': base64.b64encode(nonce).decode('ascii'),
                'ciphertext': base64.b64encode(b'Z' * 1040).decode('ascii')}


def verify_guarded_postgres(*, writer_connection, observer):
    codec = PublicEnvelopeCodec()
    account_ref = '01' * 32
    account_scope = RecordScope(ref(1), ref(2), ref(3), 1, 'profile')
    accounts = AuthCiphertextPostgresRepository(connection=writer_connection, codec=codec)
    accounts.create_account(account_ref=account_ref, email_lookup_mac='41' * 32, scope=account_scope,
                            value={'security_revision': 1}, operation_ref='42' * 32)
    checks = TestCase()

    def row_count(connection, session_ref):
        return connection.execute('SELECT count(*) FROM imortal_auth.sessions WHERE session_ref=%s',
                                  (bytes.fromhex(session_ref),)).fetchone()[0]

    for index, deny_at in enumerate((6, 7, None), 1):
        case = writer_fixture.GuardedPersistenceTests()
        writer, _ = case.make_writer(sql=True)
        local = journal_fixture.LoginJournalTests()
        try:
            local.setUp()
            prepared = case.fixture.fixture
            session_ref = f'{70 + index:02x}' * 32
            writer.subject = prepared.login['subject'] = prepared.login['subject'] | {'session_ref': session_ref}
            case.operation['scope']['subject'] = dict(writer.subject)
            case.operation['request_id'] = f'{80 + index:02x}' * 32
            writer.authority.consume.return_value = {'request_id': case.operation['request_id']}
            transcript = describe_initial_login_reservation(
                key_record=prepared.key, outstanding_challenge=prepared.login, now=1001,
            ).transcript_sha256
            evidence = replace(prepared.evidence, proof=replace(prepared.evidence.proof, transcript_sha256=transcript),
                               currentness=replace(prepared.evidence.currentness, transcript_sha256=transcript))
            scope = RecordScope(account_scope.tenant_ref, ref(10 + index), ref(20 + index), 1, 'profile')
            writer.policy = SessionPolicy('36' * 32, 20, 60)
            writer._scope = lambda *_: scope
            writer.repository = SessionCiphertextPostgresRepository(connection=writer_connection, codec=codec)
            writer.journal = local.storage
            writer._event = local.storage.current
            writer.write_plan = lambda **kwargs: ProtectedSqlSessionStore.write_plan(writer, **kwargs)
            binding = SessionBinding(**writer.subject, credential_revision=1, device_revision=1, authorization_epoch=1)
            case.state = create_state(binding=binding, policy=writer.policy, token=b'P' * 32, now=1000)
            case.plan = writer.write_plan(state=case.state, previous=None, intent_ref=case.plan['intent_ref'])
            prepared.evidence = evidence
            bound = prepared.bind_plan(case.plan)
            case.guard = replace(case.guard, evidence=evidence, binding=bound)
            observed = []

            def read(request):
                call = case.fixture.reader.call_count
                if call in (6, 7):
                    observed.append((call, row_count(writer_connection, session_ref), row_count(observer, session_ref)))
                return case.fixture.receipt(request, **({'status': 'revoked'} if call == deny_at else {}))

            case.fixture.reader.side_effect = read
            with patch.object(currentness, '_verify'):
                if deny_at is None:
                    result = case.save(writer)
                    checks.assertFalse(result['session_issued'])
                else:
                    with checks.assertRaises(CustodyDenied):
                        case.save(writer)

            checks.assertEqual(observed, [(6, 0, 0)] if deny_at == 6 else [(6, 0, 0), (7, 1, 0)])
            checks.assertEqual(row_count(observer, session_ref), int(deny_at is None))
            committed = observer.execute('SELECT count(*) FROM imortal_auth.operations WHERE operation_ref=%s',
                                         (bytes.fromhex(case.operation['request_id']),)).fetchone()[0]
            checks.assertEqual(committed, int(deny_at is None))
            event = local.storage.current(session_ref)
            checks.assertEqual(event['state'], 'sql-session-committed' if deny_at is None else 'sql-session-pending')
            if deny_at is None:
                checks.assertTrue(writer.repository.verify_committed_write(
                    scope=scope, state=case.state, account_revision=1, expected_envelope_digest=event['envelope_digest'],
                ))
        finally:
            if not local.doCleanups():
                raise RuntimeError('GUARDED_POSTGRES_JOURNAL_CLEANUP_FAILED')
    return 3
