"""Synthetic protected-process input lifecycle; no real credentials or TLS."""
import unittest
import threading
import time
from unittest.mock import patch
REAL_MONOTONIC=time.monotonic
import test_titan_authority as root
from imortal_custody.common import CustodyDenied
from imortal_custody.titan_authority import ProtectedTitanRootAuthorization
from imortal_custody.titan_inputs import ProtectedTitanMailboxInputs


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):root.Tests.setUpClass.__func__(cls)
    make_gate=root.Tests.make_gate
    collect=root.Tests.collect
    prepare=root.Tests.prepare
    def setUp(self):
        root.Tests.setUp(self)
        self.inputs=ProtectedTitanMailboxInputs(clock=lambda:self.now)
        self.addCleanup(self.inputs.close)
        self.auth=ProtectedTitanRootAuthorization(**self.prepare())
    def tearDown(self):root.Tests.tearDown(self)
    def stage(self,password=None,authority=None):
        value=bytearray(b'synthetic-input-only') if password is None else password
        ref=self.inputs.stage(authority=self.auth if authority is None else authority,password=value)
        self.assertFalse(any(value));return ref
    def test_single_use_owned_buffer(self):
        ref=self.stage();value=self.inputs.consume(authority=self.auth,reference=ref)
        try:self.assertEqual(value,b'synthetic-input-only')
        finally:value[:]=b'\0'*len(value)
        with self.assertRaises(CustodyDenied):self.inputs.consume(authority=self.auth,reference=ref)
    def test_expiry_wipes(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password'];self.now+=30
        with self.assertRaises(CustodyDenied):self.inputs.consume(authority=self.auth,reference=ref)
        self.assertFalse(any(buffer))
    def test_revocation_burns_and_wipes(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password'];self.current=False
        with self.assertRaises(CustodyDenied):self.inputs.consume(authority=self.auth,reference=ref)
        self.assertFalse(any(buffer));self.assertNotIn(ref,self.inputs._entries)
    def test_foreign_authority_cannot_consume(self):
        ref=self.stage();foreign=ProtectedTitanRootAuthorization(**self.prepare())
        with self.assertRaises(CustodyDenied):self.inputs.consume(authority=foreign,reference=ref)
        value=self.inputs.consume(authority=self.auth,reference=ref);value[:]=b'\0'*len(value)
    def test_fake_authority_denies_and_wipes(self):
        password=bytearray(b'synthetic')
        with self.assertRaises(CustodyDenied):self.inputs.stage(authority=object(),password=password)
        self.assertFalse(any(password))
    def test_revocation_during_stage_wipes_both_buffers(self):
        # Revoke after the first authorization, before the final stage check.
        def token(_):
            self.current=False
            return '7'*64
        with patch('imortal_custody.titan_inputs.secrets.token_hex',side_effect=token):
            password=bytearray(b'synthetic')
            with self.assertRaises(CustodyDenied):self.inputs.stage(authority=self.auth,password=password)
        self.assertFalse(any(password));self.assertFalse(self.inputs._entries)
    def test_same_grant_cannot_stage_parallel_inputs(self):
        ref=self.stage();password=bytearray(b'other-synthetic')
        with self.assertRaises(CustodyDenied):self.inputs.stage(authority=self.auth,password=password)
        self.assertFalse(any(password));self.assertIn(ref,self.inputs._entries)
    def test_collision_preserves_existing_handle(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password']
        other=ProtectedTitanRootAuthorization(**self.prepare())
        with patch('imortal_custody.titan_inputs.secrets.token_hex',return_value=ref):
            with self.assertRaises(CustodyDenied):self.stage(authority=other)
        self.assertTrue(any(buffer));self.assertIn(ref,self.inputs._entries)
    def test_discard_after_revocation_wipes_without_new_authority(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password'];self.current=False
        self.assertIs(self.inputs.discard(authority=self.auth,reference=ref),True)
        self.assertFalse(any(buffer));self.assertIs(self.inputs.discard(authority=self.auth,reference=ref),False)
    def test_foreign_authority_cannot_discard(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password']
        foreign=ProtectedTitanRootAuthorization(**self.prepare())
        with self.assertRaises(CustodyDenied):self.inputs.discard(authority=foreign,reference=ref)
        self.assertTrue(any(buffer))
    def test_fake_authority_cannot_discard(self):
        ref=self.stage()
        with self.assertRaises(CustodyDenied):self.inputs.discard(authority=object(),reference=ref)
        self.assertIn(ref,self.inputs._entries)
    def test_close_wipes(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password'];self.inputs.close()
        self.assertFalse(any(buffer));self.assertFalse(self.inputs._worker.is_alive())
        with self.assertRaises(CustodyDenied):self.stage()
    def test_clock_rollback_locks_vault_and_wipes(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password'];self.now-=1
        with self.assertRaises(CustodyDenied):self.inputs.consume(authority=self.auth,reference=ref)
        self.assertFalse(any(buffer));self.now+=1
        with self.assertRaises(CustodyDenied):self.stage()
    def test_invalid_passwords_denied_and_wiped(self):
        for value in (bytearray(),bytearray(b'x'*513),bytearray(b'nul\0value')):
            with self.assertRaises(CustodyDenied):self.inputs.stage(authority=self.auth,password=value)
            self.assertFalse(any(value))
    def test_invalid_limits_rejected(self):
        for options in ({'maximum':True},{'maximum':17},{'lifetime_seconds':0},{'lifetime_seconds':61},{'clock':None}):
            with self.assertRaises(CustodyDenied):ProtectedTitanMailboxInputs(**{'clock':lambda:self.now,**options})
    def test_profile_rebinding_locks_and_wipes(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password'];self.inputs._lifetime=60
        with self.assertRaises(CustodyDenied):self.inputs.consume(authority=self.auth,reference=ref)
        self.assertFalse(any(buffer))
    def test_reconciliation_grant_cannot_stage(self):
        reconcile=ProtectedTitanRootAuthorization(**self.prepare(admission_digest='0'*64))
        with self.assertRaises(CustodyDenied):self.stage(authority=reconcile)
    def test_global_capacity_and_expiry_pruning(self):
        inputs=ProtectedTitanMailboxInputs(clock=lambda:self.now,maximum=1)
        self.addCleanup(inputs.close)
        ref=inputs.stage(authority=self.auth,password=bytearray(b'synthetic-first'))
        buffer=inputs._entries[ref]['password']
        other=ProtectedTitanRootAuthorization(**self.prepare())
        password=bytearray(b'synthetic-second')
        with self.assertRaises(CustodyDenied):inputs.stage(authority=other,password=password)
        self.assertFalse(any(password));self.assertTrue(any(buffer))
        self.now+=30
        self.assertEqual(len(inputs.stage(authority=other,password=bytearray(b'synthetic-second'))),64)
        self.assertFalse(any(buffer));self.assertEqual(len(inputs._entries),1)
    def test_authority_abort_denies_consumption(self):
        ref=self.stage();buffer=self.inputs._entries[ref]['password'];self.auth.abort()
        with self.assertRaises(CustodyDenied):self.inputs.consume(authority=self.auth,reference=ref)
        self.assertFalse(any(buffer))
    def test_instance_callback_cannot_replace_root_validation(self):
        self.auth.abort();self.auth.authorize_mailbox=lambda **kw:True
        with self.assertRaises(CustodyDenied):self.stage()
    def wait_until(self,predicate):
        deadline=REAL_MONOTONIC()+3
        while not predicate() and REAL_MONOTONIC()<deadline:threading.Event().wait(0.025)
        self.assertTrue(predicate())
    def test_idle_expiry_wipes_without_request_or_background_root_access(self):
        owner=threading.get_ident();calls=[]
        def wall_clock():
            self.assertEqual(threading.get_ident(),owner)
            calls.append(True);return self.now
        inputs=ProtectedTitanMailboxInputs(clock=wall_clock,lifetime_seconds=1)
        self.addCleanup(inputs.close)
        reference=inputs.stage(authority=self.auth,password=bytearray(b'synthetic-idle-only'))
        buffer=inputs._entries[reference]['password'];before=len(calls)
        self.wait_until(lambda:not any(buffer))
        self.assertEqual(len(calls),before);self.assertFalse(inputs._closed)
        self.assertNotIn(reference,inputs._entries)
        self.assertEqual(self.journal.current(self.auth._operation['request_id'])['state'],'signing')
    def test_consumed_buffer_remains_consumers_responsibility(self):
        inputs=ProtectedTitanMailboxInputs(clock=lambda:self.now,lifetime_seconds=1)
        self.addCleanup(inputs.close)
        reference=inputs.stage(authority=self.auth,password=bytearray(b'synthetic-owned-only'))
        buffer=inputs.consume(authority=self.auth,reference=reference)
        try:
            inputs.close()
            self.assertEqual(buffer,b'synthetic-owned-only')
        finally:buffer[:]=b'\0'*len(buffer)
    def test_idle_profile_failure_wipes_and_locks_vault(self):
        reference=self.stage();buffer=self.inputs._entries[reference]['password']
        self.inputs._monotonic=lambda:0.0
        self.wait_until(lambda:self.inputs._closed)
        self.assertFalse(any(buffer))
        with self.assertRaises(CustodyDenied):self.stage()
    def test_idle_monotonic_rollback_wipes_and_locks(self):
        monotonic=[1000.0]
        with patch('imortal_custody.titan_inputs.time.monotonic',side_effect=lambda:monotonic[0]):
            inputs=ProtectedTitanMailboxInputs(clock=lambda:self.now)
            self.addCleanup(inputs.close)
            reference=inputs.stage(authority=self.auth,password=bytearray(b'synthetic-clock-only'))
            buffer=inputs._entries[reference]['password'];monotonic[0]=999.0
            self.wait_until(lambda:inputs._closed)
            self.assertFalse(any(buffer));inputs.close()
    def test_worker_start_failure_has_no_unmanaged_fallback(self):
        with patch('imortal_custody.titan_inputs.threading.Thread.start',side_effect=RuntimeError('synthetic')):
            with self.assertRaises(CustodyDenied):ProtectedTitanMailboxInputs(clock=lambda:self.now)

if __name__=='__main__':unittest.main()
