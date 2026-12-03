"""Protected software fixtures only; no real accounts, SNP or HSM services."""
import secrets
import unittest
from unittest.mock import patch, Mock
import test_session_validation as base
from imortal_custody.common import CustodyDenied
from imortal_custody.session_logout import ProtectedSessionLogout
from imortal_custody.session_policy import transition


class Tests(unittest.TestCase):
    setUpClass = base.SessionValidationTests.__dict__['setUpClass']
    setUp = base.SessionValidationTests.setUp
    tearDown = base.SessionValidationTests.tearDown
    collect = base.SessionValidationTests.collect
    make_gate = base.SessionValidationTests.make_gate
    enroll = base.SessionValidationTests.enroll
    root = base.SessionValidationTests.root
    sign = staticmethod(base.SessionValidationTests.sign)
    service = base.SessionValidationTests.service
    prepare = base.SessionValidationTests.prepare
    apply = base.SessionValidationTests.apply
    login_evidence = base.SessionValidationTests.login_evidence
    session_binding = base.SessionValidationTests.session_binding
    sessions = base.SessionValidationTests.sessions
    save = base.SessionValidationTests.save
    validator = base.SessionValidationTests.validator
    request = base.SessionValidationTests.request
    validate = base.SessionValidationTests.validate

    def begin(self):
        service, args, owned = self.request()
        logout = ProtectedSessionLogout(validation=service)
        plan = logout.prepare(**args, write_intent_ref=secrets.token_hex(32))
        self.assertEqual(owned, b'\0'*32)
        self.assertNotIn('token', str(plan)); self.assertNotIn('token', repr(logout))
        challenge, receipt = self.root(service.sessions.authority, plan)
        return logout, service, dict(challenge=challenge, root_receipt=receipt)

    def test_revocation_is_durable_terminal_and_never_issues_a_session(self):
        logout, _, args = self.begin()
        result = logout.commit(**args)
        self.assertEqual(result, dict(session_ref=self.subject['session_ref'], revision=2,
            revoked=True, session_issued=False, can_transact=False))
        self.assertTrue(self.sessions()._load(self.subject['session_ref'])[1].revoked)
        with self.assertRaises(CustodyDenied): self.validate()
        with self.assertRaises(CustodyDenied): logout.commit(**args)

    def test_wrong_token_denied_and_wiped_before_write_preparation(self):
        service, args, owned = self.request(token=b'y'*32)
        logout = ProtectedSessionLogout(validation=service)
        with self.assertRaises(CustodyDenied): logout.prepare(**args, write_intent_ref=secrets.token_hex(32))
        self.assertEqual(owned, b'\0'*32)
        self.assertFalse(self.sessions()._load(self.subject['session_ref'])[1].revoked)

    def test_rotation_after_prepare_preserves_the_new_revision(self):
        logout, _, args = self.begin()
        rotated = transition(state=self.state, binding=self.binding, policy=self.policy, token=self.token,
            now=self.now, action='rotate', replacement_token=b'y'*32)
        self.save(rotated, self.state)
        with self.assertRaises(CustodyDenied): logout.commit(**args)
        self.assertEqual(self.sessions()._load(self.subject['session_ref'])[1], rotated)
        self.state = rotated; self.token = b'y'*32
        self.assertTrue(self.validate()['current'])

    def test_expired_session_cannot_be_committed(self):
        logout, _, args = self.begin(); self.now += 20
        with self.assertRaises(CustodyDenied): logout.commit(**args)
        self.assertFalse(self.sessions()._load(self.subject['session_ref'])[1].revoked)

    def test_channel_loss_before_write_denies(self):
        logout, _, args = self.begin()
        self.channel.current_spki_digest.return_value = '0'*64
        with self.assertRaises(CustodyDenied): logout.commit(**args)

    def test_mfa_change_before_write_denies(self):
        logout, _, args = self.begin(); self.mfa.is_current_session.return_value = False
        with self.assertRaises(CustodyDenied): logout.commit(**args)
        self.assertFalse(self.sessions()._load(self.subject['session_ref'])[1].revoked)

    def test_slow_mfa_cannot_extend_session_lifetime(self):
        logout, _, args = self.begin()
        def expire(**kwargs): self.now += 20; return True
        self.mfa.is_current_session.side_effect = expire
        with self.assertRaises(CustodyDenied): logout.commit(**args)
        self.assertFalse(self.sessions()._load(self.subject['session_ref'])[1].revoked)

    def test_closed_operation_denies_and_does_not_revoke(self):
        logout, _, args = self.begin(); logout.close(); logout.close()
        with self.assertRaises(CustodyDenied): logout.commit(**args)
        self.assertFalse(self.sessions()._load(self.subject['session_ref'])[1].revoked)

    def test_wrong_write_root_resource_denies_and_burns_attempt(self):
        service, args, _ = self.request()
        logout = ProtectedSessionLogout(validation=service)
        plan = logout.prepare(**args, write_intent_ref=secrets.token_hex(32))
        plan['state_digest'] = '0'*64
        challenge, receipt = self.root(service.sessions.authority, plan)
        with self.assertRaises(CustodyDenied): logout.commit(challenge=challenge, root_receipt=receipt)
        self.assertFalse(self.sessions()._load(self.subject['session_ref'])[1].revoked)

    def test_post_commit_channel_loss_is_uncertain_and_never_retries(self):
        logout, service, args = self.begin()
        original = service.sessions.save
        previous = self.channel.current_spki_digest.return_value
        def lose_channel(**kwargs):
            value = original(**kwargs)
            self.channel.current_spki_digest.return_value = '0'*64
            return value
        with patch.object(service.sessions, 'save', side_effect=lose_channel) as write:
            with self.assertRaises(CustodyDenied): logout.commit(**args)
            self.channel.current_spki_digest.return_value = previous
            self.assertTrue(self.sessions()._load(self.subject['session_ref'])[1].revoked)
            with self.assertRaises(CustodyDenied): logout.commit(**args)
            self.assertEqual(write.call_count, 1)

    def test_invalid_composition_rejected(self):
        with self.assertRaises(CustodyDenied): ProtectedSessionLogout(validation=Mock())
        validator = self.validator(); validator.authority = validator.sessions.authority
        with self.assertRaises(CustodyDenied): ProtectedSessionLogout(validation=validator)

    def test_clock_rollback_denies(self):
        logout, _, args = self.begin(); self.now -= 1
        with self.assertRaises(CustodyDenied): logout.commit(**args)

    def test_policy_change_before_commit_denies(self):
        logout, _, args = self.begin()
        self.providers.password_policy_authority.is_current.return_value = False
        with self.assertRaises(CustodyDenied): logout.commit(**args)
        self.assertFalse(self.sessions()._load(self.subject['session_ref'])[1].revoked)

    def test_membership_change_during_mfa_denies(self):
        logout, _, args = self.begin()
        def change(**kwargs):
            self.apply('link', 2, self.extra); self.apply('revoke', 3, self.extra)
            return True
        self.mfa.is_current_session.side_effect = change
        with self.assertRaises(CustodyDenied): logout.commit(**args)
        self.assertFalse(self.sessions()._load(self.subject['session_ref'])[1].revoked)

    def test_parallel_preparations_cannot_revoke_twice(self):
        first, _, first_args = self.begin()
        second, service, second_args = self.begin()
        result = first.commit(**first_args)
        with patch.object(service.sessions, 'save', wraps=service.sessions.save) as write:
            with self.assertRaises(CustodyDenied): second.commit(**second_args)
            write.assert_not_called()
        self.assertEqual(self.sessions()._load(self.subject['session_ref'])[1].revision, result['revision'])

    def test_checkpoint_failure_after_append_stays_unavailable(self):
        logout, service, args = self.begin()
        original = service.sessions.journal._append
        def fail(make):
            original(make)
            raise CustodyDenied('synthetic private checkpoint detail')
        with patch.object(service.sessions.journal, '_append', side_effect=fail):
            with self.assertRaises(CustodyDenied) as error: logout.commit(**args)
            self.assertNotIn('synthetic private checkpoint detail', str(error.exception))
        with self.assertRaises(CustodyDenied): self.sessions()._load(self.subject['session_ref'])
        with self.assertRaises(CustodyDenied): logout.commit(**args)
