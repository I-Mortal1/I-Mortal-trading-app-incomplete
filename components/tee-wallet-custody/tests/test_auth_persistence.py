"""Software root/checkpoint composition; simulated SNP and SQL transport."""
import unittest,uuid,secrets,os
from pathlib import Path
from dataclasses import replace,asdict
from unittest.mock import Mock
import test_registration_composition as composed
import test_operation_boundary as roots
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.private_records import RecordScope
from imortal_custody.auth_postgres import AuthCiphertextPostgresRepository
from imortal_custody.auth_persistence import ProtectedAuthPersistence
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        composed.CompositionTests.__dict__['setUpClass'].__func__(cls)
        if os.environ.get('IMORTAL_DISPOSABLE_DATABASE')=='yes':
            import test_auth_postgres_integration as sql_fixture
            cls.sql_fixture=sql_fixture.Integration
            cls.sql_fixture.setUpClass()
    @classmethod
    def tearDownClass(cls):
        if hasattr(cls,'sql_fixture'):cls.sql_fixture.tearDownClass()
    collect=composed.CompositionTests.collect
    make_gate=composed.CompositionTests.make_gate
    def setUp(self):
        composed.CompositionTests.setUp(self)
        self.subject['account_ref']=secrets.token_hex(32)
        self.lookup=secrets.token_hex(32)
        self.anchor.enroll('7'*64,{'sequence':0,'head':GENESIS})
        self.path=Path(self.tmp.name)/'account-persistence'
        self.store=AuthorizationJournal(self.path,stream='7'*64,anchor=self.anchor,bootstrap=True)
        self.scope=RecordScope(*(str(uuid.uuid4()) for _ in range(3)),1,'profile')
        self.repo=AuthCiphertextPostgresRepository(connection=Mock(),codec=self.providers.codec)
        def result(**kw):return dict(record_ref=kw['scope'].record_ref,revision=kw['scope'].revision,envelope_digest='a'*64)
        self.repo.create_account=Mock(side_effect=result);self.repo.replace_account=Mock(side_effect=result)
        self.repo.verify_committed_write = Mock(return_value=True)
        self.repo.read=Mock(return_value={'private':'synthetic personal record'})
    def tearDown(self):self.store.close();composed.CompositionTests.tearDown(self)
    def service(self):return ProtectedAuthPersistence(authority=self.make_gate(),repository=self.repo,journal=self.store)
    def request(self,svc,plan,op='record.write'):
        c=svc.authority.issue(subject=self.subject,operation=op,resource_digest=digest(plan),workload_digest='c'*64,policy_revision=1,grant_revision=1)
        r=roots.OperationTests.receipt(self,c);r['payload']['workload_digest']='c'*64;r['signature']=b64(self.key.sign(canonical(r['payload'])))
        return dict(challenge=c,root_receipt=r)
    def prepared(self,scope=None,previous=0):
        svc=self.service();args=dict(subject=self.subject,scope=scope or self.scope,value={'private':'synthetic personal record'},previous_revision=previous,intent_ref=secrets.token_hex(32),email_lookup_mac=self.lookup if previous==0 else None)
        return svc,args,self.request(svc,svc.write_plan(**args))
    def save(self,scope=None,previous=0):
        svc,args,req=self.prepared(scope,previous);return svc.save(**args,**req)
    def read(self,scope=None):
        scope=scope or self.scope;svc=self.service();intent=secrets.token_hex(32)
        plan=dict(protocol='imortal-auth-account-read-v1',subject_digest=digest(self.subject),scope=asdict(scope),intent_ref=intent)
        return svc.read(subject=self.subject,scope=scope,intent_ref=intent,**self.request(svc,plan,'record.read'))
    def test_save_read_root_bound_no_activation(self):
        r=self.save();self.assertTrue(r['persisted']);self.assertFalse(r['session_issued']);self.assertFalse(r['can_transact'])
        self.assertEqual(self.read(),{'private':'synthetic personal record'})
        self.assertEqual(self.repo.read.call_args.kwargs['expected_envelope_digest'],'a'*64)
        self.assertNotIn(b'synthetic personal record',self.path.read_bytes())
    def test_changed_value_denied(self):
        svc,args,req=self.prepared();args['value']={'private':'changed'}
        with self.assertRaises(CustodyDenied):svc.save(**args,**req)
        self.repo.create_account.assert_not_called()
    def test_replay_never_rewrites(self):
        svc,args,req=self.prepared();svc.save(**args,**req)
        with self.assertRaises(CustodyDenied):svc.save(**args,**req)
        self.assertEqual(self.repo.create_account.call_count,1)
    def test_uncertain_sql_blocks_retry_and_read(self):
        self.repo.create_account.side_effect=RuntimeError('secret provider detail')
        with self.assertRaisesRegex(CustodyDenied,'UNCERTAIN'):self.save()
        self.repo.create_account.side_effect=None
        with self.assertRaises(CustodyDenied):self.save()
        with self.assertRaises(CustodyDenied):self.read()
        self.assertEqual(self.repo.create_account.call_count,1)
    def test_new_revision_supersedes_old(self):
        self.save();new=replace(self.scope,revision=2);self.save(new,1)
        with self.assertRaises(CustodyDenied):self.read()
        self.assertEqual(self.read(new),{'private':'synthetic personal record'})
    def test_missing_root_commit_denies_read(self):
        self.save();event=self.store.current(ProtectedAuthPersistence.slot(self.subject['account_ref']))
        original=self.authority.journal.current
        self.authority.journal.current=lambda ref:None if ref==event['operation_id'] else original(ref)
        with self.assertRaises(CustodyDenied):self.read()
    def test_checkpoint_failure_prevents_sql(self):
        self.store.anchor.compare_and_swap=lambda *a:False
        with self.assertRaises(CustodyDenied):self.save()
        self.repo.create_account.assert_not_called()
    def test_final_checkpoint_failure_keeps_pending(self):
        original=self.store._append;count=0
        def append(make):
            nonlocal count
            count+=1
            if count==2:raise CustodyDenied('CHECKPOINT_UNAVAILABLE')
            return original(make)
        self.store._append=append
        with self.assertRaises(CustodyDenied):self.save()
        self.assertEqual(self.repo.create_account.call_count,1)
        with self.assertRaises(CustodyDenied):self.read()
    def test_revoked_channel_prevents_sql(self):
        svc,args,req=self.prepared();self.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):svc.save(**args,**req)
        self.repo.create_account.assert_not_called()
    @unittest.skipUnless(os.environ.get('IMORTAL_DISPOSABLE_DATABASE')=='yes','requires disposable PostgreSQL')
    def test_real_sql_roundtrip_and_valid_ciphertext_substitution_denied(self):
        self.repo=AuthCiphertextPostgresRepository(connection=self.sql_fixture.conn,codec=self.providers.codec)
        self.save();self.assertEqual(self.read(),{'private':'synthetic personal record'})
        new=replace(self.scope,revision=2);self.save(new,1)
        self.assertEqual(self.read(new),{'private':'synthetic personal record'})
        # Even another correctly encrypted envelope at the same version cannot
        # replace the independently committed ciphertext fingerprint.
        import base64
        envelope=self.providers.codec.seal(new,{'private':'substituted'})
        self.sql_fixture.admin.execute('UPDATE imortal_auth.records SET nonce=%s,ciphertext=%s WHERE record_ref=%s',
            (base64.b64decode(envelope['nonce']),base64.b64decode(envelope['ciphertext']),new.record_ref))
        with self.assertRaises(CustodyDenied):self.read(new)
    @unittest.skipUnless(os.environ.get('IMORTAL_DISPOSABLE_DATABASE')=='yes','requires disposable PostgreSQL')
    def test_real_sql_commit_then_transport_loss_remains_unavailable(self):
        self.repo=AuthCiphertextPostgresRepository(connection=self.sql_fixture.conn,codec=self.providers.codec)
        original=self.repo.create_account
        def lost(**kwargs):
            original(**kwargs)
            raise RuntimeError('simulated reply loss after durable SQL commit')
        self.repo.create_account=lost
        with self.assertRaises(CustodyDenied):self.save()
        row=self.sql_fixture.admin.execute('SELECT count(*) FROM imortal_auth.accounts WHERE account_ref=%s',
            (bytes.fromhex(self.subject['account_ref']),)).fetchone()
        self.assertEqual(row[0],1)
        with self.assertRaises(CustodyDenied):self.read()
        with self.assertRaises(CustodyDenied):self.save()
    def test_fake_authority_rejected(self):
        with self.assertRaises(CustodyDenied):ProtectedAuthPersistence(authority=Mock(),repository=self.repo,journal=self.store)
    def test_foreign_record_successor_denied(self):
        self.save()
        with self.assertRaises(CustodyDenied):self.save(replace(self.scope,revision=2,record_ref=str(uuid.uuid4())),1)
        self.repo.replace_account.assert_not_called()
        self.repo.verify_committed_write.assert_called_once_with(
            account_ref=self.subject['account_ref'], scope=self.scope,
            expected_envelope_digest='a'*64,
        )
if __name__=='__main__':unittest.main()
