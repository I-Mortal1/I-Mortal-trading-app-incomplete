import unittest
from dataclasses import replace
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.session_policy import (SessionPolicy, SessionBinding, ProtectedSessionInputs,
                                         create_state, transition)


class SessionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = SessionPolicy('a'*64, 20, 60)
        self.binding = SessionBinding('1'*64, '2'*64, '3'*64, '4'*64, 1, 1, 1)
        self.token = b'x'*32
        self.state = create_state(binding=self.binding, policy=self.policy, token=self.token, now=100)

    def run_transition(self, **fields):
        args = dict(state=self.state, binding=self.binding, policy=self.policy, token=self.token,
                    now=110, action='validate')
        args.update(fields)
        return transition(**args)

    def test_polling_cannot_extend_idle_lifetime(self):
        self.assertEqual(self.run_transition(), self.state)
        with self.assertRaises(CustodyDenied): self.run_transition(now=120)

    def test_rotate_rejects_old_token_and_preserves_absolute_expiry(self):
        state = self.run_transition(action='rotate', replacement_token=b'y'*32)
        self.assertEqual((state.revision, state.idle_expiry, state.absolute_expiry), (2, 130, 160))
        with self.assertRaises(CustodyDenied): self.run_transition(state=state)
        state = self.run_transition(state=state, now=129, action='rotate',
                                    token=b'y'*32, replacement_token=b'z'*32)
        state = self.run_transition(state=state, now=148, action='rotate',
                                    token=b'z'*32, replacement_token=b'w'*32)
        self.assertEqual(state.idle_expiry, 160)
        with self.assertRaises(CustodyDenied): self.run_transition(state=state, token=b'w'*32, now=160)

    def test_logout_is_terminal(self):
        state = self.run_transition(action='logout')
        self.assertTrue(state.revoked)
        with self.assertRaises(CustodyDenied): self.run_transition(state=state)

    def test_every_binding_change_invalidates(self):
        for field in self.binding.__dataclass_fields__:
            old = getattr(self.binding, field)
            new = 'f'*64 if isinstance(old, str) else old+1
            with self.subTest(field=field), self.assertRaises(CustodyDenied):
                self.run_transition(binding=replace(self.binding, **{field: new}))

    def test_policy_change_clock_rollback_wrong_token(self):
        for kwargs in ({'policy': replace(self.policy, idle_seconds=21)}, {'now':99},
                       {'token':b'q'*32}, {'now':True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(CustodyDenied): self.run_transition(**kwargs)

    def test_rotation_requires_different_exact_token(self):
        for token in (None, b'short', self.token):
            with self.assertRaises(CustodyDenied): self.run_transition(action='rotate', replacement_token=token)
        with self.assertRaises(CustodyDenied): self.run_transition(replacement_token=b'y'*32)

    def test_invalid_limits_and_state(self):
        for idle, absolute in ((0,60), (61,60), (20,32*86400), (True,60)):
            with self.assertRaises(CustodyDenied): SessionPolicy('a'*64,idle,absolute)
        with self.assertRaises(CustodyDenied): replace(self.state, idle_expiry=100)
        with self.assertRaises(CustodyDenied): replace(self.state, revision=True)

    def test_native_handles_one_use_bound_and_wiped_on_close(self):
        now = [100]
        registry = ProtectedSessionInputs(clock=lambda:now[0])
        subject = {k:getattr(self.binding,k) for k in ('account_ref','device_ref','session_ref','grant_ref')}
        ref = registry.stage(subject=subject, action='rotate', payload={'token':self.token}, authorize=lambda:None)
        plan = dict(intent_ref=ref, subject_digest=digest(subject), account_ref=subject['account_ref'], action='rotate')
        with self.assertRaises(CustodyDenied):
            registry.consume(plan=dict(plan, action='logout'), subject=subject, authorize=lambda:None)
        buffers = registry.consume(plan=plan, subject=subject, authorize=lambda:None)
        self.assertEqual(buffers['token'], self.token)
        buffers['token'][:] = b'\0'*32
        with self.assertRaises(CustodyDenied): registry.consume(plan=plan, subject=subject, authorize=lambda:None)
        ref = registry.stage(subject=subject, action='validate', payload={'token':self.token}, authorize=lambda:None)
        owned = registry._entries[ref]['payload']['token']
        registry.close()
        self.assertEqual(owned, b'\0'*32)

    def test_expired_and_unauthorized_handles_fail(self):
        now=[100]; registry=ProtectedSessionInputs(clock=lambda:now[0], lifetime_seconds=1)
        subject={k:getattr(self.binding,k) for k in ('account_ref','device_ref','session_ref','grant_ref')}
        ref=registry.stage(subject=subject,action='validate',payload={'token':self.token},authorize=lambda:None)
        now[0]=101
        with self.assertRaises(CustodyDenied):
            registry.consume(plan=dict(intent_ref=ref,subject_digest=digest(subject),account_ref=subject['account_ref'],action='validate'),subject=subject,authorize=lambda:None)
        def deny(): raise CustodyDenied('DENIED')
        with self.assertRaises(CustodyDenied):
            registry.stage(subject=subject,action='validate',payload={'token':self.token},authorize=deny)
