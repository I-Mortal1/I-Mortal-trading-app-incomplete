"""Real Argon2id/encryption/root signatures with synthetic policy and input services."""
import copy
import shutil
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch
import test_operation_boundary as fixture
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied, canonical, digest
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.password_credentials import PasswordPolicy, ProtectedPasswordCredentials
from imortal_custody.private_records import PrivateRecordCodec, RecordScope
from imortal_custody.record_cipher import AttestedRecordCipher

PASSWORD = b'synthetic-long-password-never-persist'


class PasswordTests(unittest.TestCase):
    def setUp(self):
        fixture.OperationTests.setUp(self)
        self.root = Path(self.tmp.name)
        self.anchor.enroll('9'*64, {'sequence':0, 'head': GENESIS})
        self.records = AuthorizationJournal(self.root/'credentials', stream='9'*64, anchor=self.anchor, bootstrap=True)
        self.ids = [str(uuid.uuid4()) for _ in range(3)]
        auth = Mock(); auth.authorize.return_value = True
        release = Mock(); release.release_record_dek.return_value = b'x'*32
        self.codec = PrivateRecordCodec(authorizer=auth, cipher=AttestedRecordCipher(release_authority=release))
        self.policy = PasswordPolicy(1,65536,2,1)
        self.inputs = Mock(); self.payload={'password': PASSWORD}
        self.inputs.consume.side_effect=lambda **kw: copy.deepcopy(self.payload)
        self.attempts=Mock();self.attempts.reserve.return_value=True
        self.screening=Mock();self.screening.is_acceptable.return_value=True
        self.approval=Mock();self.approval.is_current.return_value=True
        self.service = self.make_service()
        self.counter=0

    def make_service(self):
        return ProtectedPasswordCredentials(journal=self.records, authority=self.authority, codec=self.codec,
            resolve_scope=lambda account, rev: RecordScope(*self.ids,rev,'profile'), input_registry=self.inputs,
            attempts=self.attempts,screening=self.screening,policy_authority=self.approval,
            policies={self.policy.identifier:self.policy}, current_policy=self.policy.identifier,clock=lambda:self.now)

    def tearDown(self):
        self.records.close();fixture.OperationTests.tearDown(self)

    def request(self,action,revision,reference=None):
        self.counter+=1
        plan=self.service.describe(subject=self.subject,action=action,revision=revision,
            intent_ref=reference or digest({'intent':self.counter}),policy_digest=self.service.current_policy)
        challenge=self.authority.issue(subject=self.subject,operation='record.read' if action=='verify' else 'record.write',
            resource_digest=digest(plan),workload_digest='2'*64,policy_revision=1,grant_revision=1)
        receipt=fixture.OperationTests.receipt(self,challenge)
        receipt['payload'].update(committed_at=self.now,expires_at=self.now+100)
        receipt['signature']=b64(self.key.sign(canonical(receipt['payload'])))
        return dict(plan=plan,challenge=challenge,root_receipt=receipt)

    def apply(self,action,revision):return self.service.apply(**self.request(action,revision))

    def test_real_password_verification_restart_and_ciphertext_only(self):
        self.assertTrue(self.apply('create',1)['credential_stored'])
        self.assertTrue(self.apply('verify',1)['matched'])
        self.records.close();self.records=AuthorizationJournal(self.root/'credentials',stream='9'*64,anchor=self.anchor)
        self.service=self.make_service()
        self.assertTrue(self.apply('verify',1)['matched'])
        for path in self.root.glob('credentials*'):
            self.assertNotIn(PASSWORD,path.read_bytes())
            self.assertNotIn(b'verifier',path.read_bytes())
        self.payload={'password':b'wrong-but-long-password'}
        result=self.apply('verify',1)
        self.assertFalse(result['matched']);self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact'])

    def test_replace_requires_old_password_and_preserves_revision(self):
        self.apply('create',1)
        self.payload={'password':b'wrong-long-old-password','new_password':b'new-synthetic-long-password'}
        with self.assertRaises(CustodyDenied):self.apply('replace',2)
        self.payload={'password':PASSWORD,'new_password':b'new-synthetic-long-password'}
        self.assertEqual(self.apply('replace',2)['revision'],2)
        self.payload={'password':PASSWORD};self.assertFalse(self.apply('verify',2)['matched'])
        self.payload={'password':b'new-synthetic-long-password'};self.assertTrue(self.apply('verify',2)['matched'])

    def test_creation_replay_and_duplicate_never_replace_password(self):
        request=self.request('create',1);self.service.apply(**request)
        with self.assertRaises(CustodyDenied):self.service.apply(**request)
        with self.assertRaises(CustodyDenied):self.apply('create',1)
        self.assertTrue(self.apply('verify',1)['matched'])

    def test_breached_password_or_unknown_policy_denied_before_write(self):
        self.screening.is_acceptable.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('create',1)
        self.assertIsNone(self.records.current(self.service.slot(self.subject['account_ref'])))
        self.screening.is_acceptable.return_value=True;self.approval.is_current.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('create',1)

    def test_rate_limit_and_full_hash_slots_do_not_consume_secret(self):
        self.attempts.reserve.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('create',1)
        self.inputs.consume.assert_not_called()
        self.attempts.reserve.return_value=True
        self.service.slots.acquire()
        try:
            with self.assertRaises(CustodyDenied):self.apply('create',1)
        finally:self.service.slots.release()
        self.inputs.consume.assert_not_called()

    def test_invalid_password_lengths_and_raw_string_denied(self):
        for value in [b'short',b'a'*129,'raw string password',b'\xff'*20]:
            self.payload={'password':value}
            with self.assertRaises(CustodyDenied):self.apply('create',1)
        self.assertIsNone(self.records.current(self.service.slot(self.subject['account_ref'])))

    def test_wrong_root_or_changed_plan_never_consumes_password(self):
        request=self.request('create',1);request['root_receipt']['signature']='x'*86
        with self.assertRaises(CustodyDenied):self.service.apply(**request)
        request=self.request('create',1);request['plan']['intent_ref']='1'*64
        with self.assertRaises(CustodyDenied):self.service.apply(**request)
        self.inputs.consume.assert_not_called()

    def test_policy_cost_caps_and_no_accepting_default_dependencies(self):
        for policy in [PasswordPolicy(True,65536,2,1),PasswordPolicy(1,8,2,1),
                       PasswordPolicy(1,999999999,2,1),PasswordPolicy(1,65536,999,1),PasswordPolicy(1,65536,2,100)]:
            with self.assertRaises(CustodyDenied):policy.validate()
        self.service.inputs=None
        with self.assertRaises(CustodyDenied):self.apply('create',1)

    def test_slow_input_revocation_and_expiry_never_write(self):
        def revoke(**kw):self.current=False;return {'password':PASSWORD}
        self.inputs.consume.side_effect=revoke
        with patch.object(self.service, '_derive', side_effect=AssertionError('must not hash after revocation')) as derive:
            with self.assertRaises(CustodyDenied):self.apply('create',1)
            derive.assert_not_called()
        self.assertIsNone(self.records.current(self.service.slot(self.subject['account_ref'])))

    def test_account_hash_binding_and_no_normalization_of_password(self):
        policy=self.policy;salt=b's'*16
        first=self.service._derive(bytearray(PASSWORD),policy,salt,'c'*64)
        second=self.service._derive(bytearray(PASSWORD),policy,salt,'a'*64)
        self.assertNotEqual(first,second)
        first[:]=b'\0'*32;second[:]=b'\0'*32
        self.payload={'password':b'  whitespace preserved  '};self.apply('create',1)
        self.payload={'password':b'whitespace preserved'};self.assertFalse(self.apply('verify',1)['matched'])

    def test_policy_upgrade_requires_separate_root_rehash(self):
        self.apply('create',1)
        new_policy=PasswordPolicy(2,65536,3,1)
        self.service.policies[new_policy.identifier]=new_policy
        self.service.current_policy=new_policy.identifier
        self.assertTrue(self.apply('verify',1)['rehash_required'])
        self.assertEqual(self.apply('rehash',2)['revision'],2)
        self.assertFalse(self.apply('verify',2)['rehash_required'])

    def test_real_one_use_inputs_compose_with_root_and_encrypted_credentials(self):
        from imortal_custody.password_inputs import ProtectedPasswordInputs
        inputs=ProtectedPasswordInputs(clock=lambda:self.now)
        self.service.inputs=inputs
        try:
            for action in ('create','verify'):
                ref=inputs.stage(subject=self.subject,action=action,payload={'password':PASSWORD},authorize=lambda:None)
                owned=inputs._entries[ref]['payload']['password']
                result=self.service.apply(**self.request(action,1,ref))
                self.assertTrue(result['credential_stored'] if action=='create' else result['matched'])
                self.assertFalse(any(owned))
                self.assertNotIn(ref,inputs._entries)
            ref=inputs.stage(subject=self.subject,action='rehash',payload={'password':PASSWORD},authorize=lambda:None)
            owned=inputs._entries[ref]['payload']['password']
            self.screening.is_acceptable.return_value=False
            with self.assertRaises(CustodyDenied):self.service.apply(**self.request('rehash',2,ref))
            self.assertFalse(any(owned))
        finally: inputs.close()

    def test_expiry_during_policy_lookup_prevents_secret_access(self):
        def expire(**kw):
            self.now+=200
            return True
        self.approval.is_current.side_effect=expire
        with self.assertRaises(CustodyDenied):self.apply('create',1)
        self.inputs.consume.assert_not_called()

    def test_anchor_ambiguity_never_publishes_or_overwrites(self):
        original=self.anchor.compare_and_swap
        def fail(stream,*args):return False if stream=='9'*64 else original(stream,*args)
        self.anchor.compare_and_swap=fail
        with self.assertRaises(CustodyDenied):self.apply('create',1)
        self.anchor.compare_and_swap=original
        with self.assertRaises(CustodyDenied):self.apply('verify',1)

    def test_unknown_stored_policy_never_drives_unbounded_kdf(self):
        self.apply('create',1)
        original=self.codec.open
        def tampered(scope,envelope):
            record=original(scope,envelope)
            record['policy_digest']='1'*64
            return record
        self.codec.open=tampered
        self.inputs.consume.reset_mock()
        with self.assertRaises(CustodyDenied):self.apply('verify',1)
        self.inputs.consume.assert_not_called()

    def test_rollback_and_unknown_account_fail_closed(self):
        self.assertFalse(self.apply('verify',1)['matched'])
        self.apply('create',1)
        self.records.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        shutil.copyfile(self.root/'credentials',self.root/'snapshot')
        self.apply('rehash',2);self.records.close()
        shutil.copyfile(self.root/'snapshot',self.root/'credentials')
        with self.assertRaises(CustodyDenied):AuthorizationJournal(self.root/'credentials',stream='9'*64,anchor=self.anchor)


if __name__=='__main__':unittest.main()
