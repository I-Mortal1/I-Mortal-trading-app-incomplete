"""Opt-in local SQL session tests. Software encryption, not hardware attestation."""
import os,unittest,uuid
from dataclasses import replace
import test_auth_postgres_integration as fixture
from imortal_custody.common import CustodyDenied
from imortal_custody.session_policy import SessionPolicy,SessionBinding,create_state,transition
from imortal_custody.session_postgres import SessionCiphertextPostgresRepository
from imortal_custody.private_records import RecordScope

@unittest.skipUnless(os.environ.get('IMORTAL_DISPOSABLE_DATABASE')=='yes','requires disposable local PostgreSQL')
class Tests(unittest.TestCase):
    setUpClass=fixture.Integration.__dict__['setUpClass']
    tearDownClass=fixture.Integration.__dict__['tearDownClass']
    def setUp(self):
        fixture.Integration.setUp(self)
        fixture.Integration.create(self)
        self.account_scope=self.scope
        self.scope=RecordScope(self.account_scope.tenant_ref,str(uuid.uuid4()),str(uuid.uuid4()),1,'profile')
        self.allowed_scopes={self.account_scope,self.scope};outer=self
        class Auth:
            def authorize(self,scope,op):return outer.allowed and scope in outer.allowed_scopes
        self.repo.codec.authorizer=Auth()
        self.sessions=SessionCiphertextPostgresRepository(connection=self.conn,codec=self.repo.codec)
        self.policy=SessionPolicy('a'*64,20,60)
        self.binding=SessionBinding(self.account,'b'*64,os.urandom(32).hex(),'d'*64,1,1,1)
        self.state=create_state(binding=self.binding,policy=self.policy,token=b'x'*32,now=1000)
        self.subject={k:getattr(self.binding,k) for k in ('account_ref','device_ref','session_ref','grant_ref')}
    def save(self,state=None,previous=None,fingerprint=None,scope=None,account_revision=1):
        state=state or self.state;scope=scope or replace(self.scope,revision=state.revision)
        self.allowed_scopes.add(scope)
        return self.sessions.save(scope=scope,state=state,previous=previous,account_revision=account_revision,
            policy=self.policy,now=state.touched_at,maximum_sessions=1,operation_ref=os.urandom(32).hex(),
            previous_envelope_digest=fingerprint)
    def read(self,result,scope=None,account_revision=1):
        return self.sessions.read(scope=scope or self.scope,subject=self.subject,account_revision=account_revision,
            expected_envelope_digest=result['envelope_digest'])
    def test_create_roundtrip_encrypted(self):
        result=self.save();self.assertEqual(self.read(result),self.state)
        row=self.admin.execute('SELECT ciphertext FROM imortal_auth.records WHERE record_ref=%s',(self.scope.record_ref,)).fetchone()
        self.assertNotIn(self.state.token_digest.encode(),bytes(row[0]));self.assertNotIn(b'x'*32,bytes(row[0]))
    def test_rotation_supersedes_old_state(self):
        result=self.save();new=transition(state=self.state,binding=self.binding,policy=self.policy,token=b'x'*32,now=1001,action='rotate',replacement_token=b'y'*32)
        saved=self.save(new,self.state,result['envelope_digest'])
        with self.assertRaises(CustodyDenied):self.read(result)
        current=self.read(saved,replace(self.scope,revision=2));self.assertEqual(current,new)
        with self.assertRaises(CustodyDenied):transition(state=current,binding=self.binding,policy=self.policy,token=b'x'*32,now=1001,action='validate')
    def test_logout_terminal(self):
        result=self.save();closed=transition(state=self.state,binding=self.binding,policy=self.policy,token=b'x'*32,now=1001,action='logout')
        saved=self.save(closed,self.state,result['envelope_digest']);self.assertTrue(self.read(saved,replace(self.scope,revision=2)).revoked)
        with self.assertRaises(CustodyDenied):self.save(replace(closed,revision=3,revoked=False),closed,saved['envelope_digest'])
    def test_forged_previous_state_denied(self):
        result=self.save();new=transition(state=self.state,binding=self.binding,policy=self.policy,token=b'x'*32,now=1001,action='rotate',replacement_token=b'y'*32)
        with self.assertRaises(CustodyDenied):self.save(new,replace(self.state,token_digest='f'*64),result['envelope_digest'])
        self.assertEqual(self.read(result),self.state)
    def test_account_change_invalidates_session(self):
        result=self.save();new=replace(self.account_scope,revision=2);self.allowed_scopes.add(new)
        self.repo.replace_account(account_ref=self.account,scope=new,value={'credential_revision':2},previous_revision=1,operation_ref=os.urandom(32).hex())
        for generation in (1,2):
            with self.assertRaises(CustodyDenied):self.read(result,account_revision=generation)
    def test_session_quota(self):
        result=self.save();other=replace(self.binding,session_ref=os.urandom(32).hex())
        state=create_state(binding=other,policy=self.policy,token=b'z'*32,now=1000)
        with self.assertRaises(CustodyDenied):self.save(state,scope=replace(self.scope,record_ref=str(uuid.uuid4())))
        self.assertEqual(self.read(result),self.state)
    def test_concurrent_session_quota(self):
        import psycopg
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier=Barrier(2);jobs=[]
        for _ in range(2):
            scope=replace(self.scope,record_ref=str(uuid.uuid4()))
            self.allowed_scopes.add(scope)
            state=create_state(binding=replace(self.binding,session_ref=os.urandom(32).hex()),policy=self.policy,token=os.urandom(32),now=1000)
            jobs.append((scope,state))
        def run(job):
            scope,state=job
            with psycopg.connect(**fixture.fixture_connection_options(os.environ)) as connection:
                connection.execute('SET ROLE imortal_auth_runtime')
                adapter=SessionCiphertextPostgresRepository(connection=connection,codec=self.repo.codec)
                barrier.wait(timeout=10)
                try:
                    adapter.save(scope=scope,state=state,previous=None,account_revision=1,policy=self.policy,now=1000,
                        maximum_sessions=1,operation_ref=os.urandom(32).hex())
                    return True
                except CustodyDenied:return False
        with ThreadPoolExecutor(2) as pool:results=list(pool.map(run,jobs))
        self.assertEqual(sum(results),1)
        count=self.admin.execute('SELECT count(*) FROM imortal_auth.sessions WHERE account_ref=%s',
            (bytes.fromhex(self.account),)).fetchone()[0]
        self.assertEqual(count,1)
    def test_foreign_device_denied(self):
        result=self.save();self.subject['device_ref']='f'*64
        with self.assertRaises(CustodyDenied):self.read(result)
    def test_revoked_codec_authority_denied(self):
        result=self.save();self.allowed=False
        with self.assertRaises(CustodyDenied):self.read(result)
    def test_wrong_tenant(self):
        with self.assertRaises(CustodyDenied):self.save(scope=replace(self.scope,tenant_ref=str(uuid.uuid4())))
    def test_metadata_tampering(self):
        result=self.save();self.admin.execute('UPDATE imortal_auth.sessions SET idle_expires=idle_expires+1 WHERE session_ref=%s',(bytes.fromhex(self.binding.session_ref),))
        with self.assertRaises(CustodyDenied):self.read(result)
    def test_fingerprint_required(self):
        self.save()
        with self.assertRaises(CustodyDenied):self.read({'envelope_digest':'f'*64})
    def test_expired_transition_denied(self):
        result=self.save();new=replace(self.state,revision=2,touched_at=1021,idle_expiry=1041,token_digest='e'*64)
        with self.assertRaises(CustodyDenied):self.save(new,self.state,result['envelope_digest'])
if __name__=='__main__':unittest.main()
