import base64,unittest,uuid
from contextlib import contextmanager
from types import SimpleNamespace
from imortal_custody.auth_postgres import AuthCiphertextPostgresRepository
from imortal_custody.private_records import RecordScope
from imortal_custody.common import CustodyDenied,digest
class Codec:
    allowed=True
    def _authorize(self,s,o):
        if not self.allowed: raise CustodyDenied('DENIED')
    def seal(self,s,v):
        self._authorize(s,'seal')
        return dict(format=1,tenant_ref=s.tenant_ref,record_ref=s.record_ref,key_ref=s.key_ref,revision=s.revision,nonce=base64.b64encode(b'n'*12).decode(),ciphertext=base64.b64encode(b'c'*1040).decode())
    def open(self,s,e):
        self._authorize(s,'open')
        if e['revision']!=s.revision: raise CustodyDenied('STALE')
        return {'protected':True}
class Connection:
    def __init__(self): self.info=SimpleNamespace(transaction_status=0); self.queries=[]; self.rows=[]; self.committed=False
    @contextmanager
    def transaction(self):
        yield
        self.committed=True
    def execute(self,q,p):
        self.queries.append((q,p)); row=None if 'set_config' in q else self.rows.pop(0)
        return SimpleNamespace(fetchone=lambda:row)
class Tests(unittest.TestCase):
    def setUp(self):
        self.scope=RecordScope(*(str(uuid.uuid4()) for _ in range(3)),1,'profile')
        self.db=Connection(); self.codec=Codec(); self.repo=AuthCiphertextPostgresRepository(connection=self.db,codec=self.codec)
        self.args=dict(account_ref='11'*32,scope=self.scope,value={'email':'plaintext sentinel'},operation_ref='22'*32)
    def create(self): return self.repo.create_account(email_lookup_mac='33'*32,**self.args)
    def test_ciphertext_only(self):
        self.db.rows=[(1,)]; self.create(); self.assertTrue(self.db.committed)
        self.assertNotIn('plaintext sentinel',repr(self.db.queries)); self.assertEqual(len(self.db.queries[-1][1][-2]),1040)
    def test_authorization_required(self):
        self.codec.allowed=False
        with self.assertRaises(CustodyDenied): self.create()
        self.assertEqual(self.db.queries,[])
    def test_ambient_transaction_rejected(self):
        self.db.info.transaction_status=2
        with self.assertRaisesRegex(CustodyDenied,'IDLE_SQL_TRANSACTION_REQUIRED'): self.create()
        self.assertEqual(self.db.queries,[])
    def test_uncertain_no_retry(self):
        self.db.rows=[None]
        with self.assertRaisesRegex(CustodyDenied,'UNCERTAIN'): self.create()
        self.assertEqual(len(self.db.queries),2); self.assertFalse(self.db.committed)
    def test_wrong_binding_rejected(self):
        self.args['scope']=RecordScope(self.scope.tenant_ref,self.scope.record_ref,self.scope.key_ref,2,'profile'); self.db.rows=[(uuid.uuid4(),uuid.uuid4())]
        with self.assertRaisesRegex(CustodyDenied,'UNCERTAIN'): self.repo.replace_account(previous_revision=1,**self.args)
        self.assertFalse(any('replace_account' in q for q,_ in self.db.queries))
    def test_replacement_locked(self):
        self.args['scope']=RecordScope(self.scope.tenant_ref,self.scope.record_ref,self.scope.key_ref,2,'profile')
        self.db.rows=[(True,),(2,)]
        self.assertEqual(self.repo.replace_account(previous_revision=1,**self.args)['revision'],2); self.assertIn('lock_account_record',self.db.queries[1][0])
    def test_post_commit_authority_loss_is_uncertain(self):
        self.db.rows=[(1,)]
        original=self.db.transaction
        @contextmanager
        def transaction():
            with original(): yield
            self.codec.allowed=False
        self.db.transaction=transaction
        with self.assertRaisesRegex(CustodyDenied,'UNCERTAIN'): self.create()
        self.assertTrue(self.db.committed)
    def test_provider_errors_sanitized(self):
        def fail(*args): raise RuntimeError('provider credential sentinel')
        self.db.execute=fail
        with self.assertRaises(CustodyDenied) as error: self.create()
        self.assertNotIn('sentinel',str(error.exception))
    def test_stale_read(self):
        self.db.rows=[(self.scope.key_ref,2,b'n'*12,b'c'*1040)]
        with self.assertRaisesRegex(CustodyDenied,'STALE'): self.repo.read(account_ref='11'*32,scope=self.scope)
    def test_expected_envelope_fingerprint_required(self):
        self.db.rows=[(self.scope.key_ref,1,b'n'*12,b'c'*1040)]
        with self.assertRaisesRegex(CustodyDenied,'ENVELOPE_NOT_CURRENT'):
            self.repo.read(account_ref='11'*32,scope=self.scope,expected_envelope_digest='0'*64)
    def test_write_returns_ciphertext_fingerprint(self):
        self.db.rows=[(1,)];result=self.create()
        envelope=dict(format=1,tenant_ref=self.scope.tenant_ref,record_ref=self.scope.record_ref,
            key_ref=self.scope.key_ref,revision=1,nonce=base64.b64encode(b'n'*12).decode(),
            ciphertext=base64.b64encode(b'c'*1040).decode())
        self.assertEqual(result['envelope_digest'],digest(envelope))
    def test_read_binding(self):
        self.db.rows=[(self.scope.key_ref,1,b'n'*12,b'c'*1040)]
        self.assertEqual(self.repo.read(account_ref='11'*32,scope=self.scope),{'protected':True})
        self.assertEqual(self.db.queries[-1][1],(bytes.fromhex('11'*32),self.scope.tenant_ref,self.scope.record_ref))
if __name__=='__main__': unittest.main()
