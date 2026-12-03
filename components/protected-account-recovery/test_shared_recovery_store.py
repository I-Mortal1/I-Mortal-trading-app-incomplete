"""Encrypted publication with real software root/codec/issuer/consumer fixtures."""
import copy,hashlib,secrets,unittest,uuid
from pathlib import Path
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.private_records import RecordScope
from shared_recovery_store import ProtectedSharedRecoveryGrantStore as Store
from shared_recovery_issuer import ProtectedSharedRecoveryGrantIssuer as Issuer
from test_shared_recovery_issuer import SharedIssuerTests
from test_shared_recovery_authorization import ref

class SharedStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SharedIssuerTests.setUpClass()
    def setUp(self):
        self.f=SharedIssuerTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.grant=self.f.issue();self.allowed=True;self.issued_allowed=True;self.access_allowed=True;self.scope_revision=1;self.access_effect=None
        self.stream=ref('publication-stream');self.f.r.anchor.enroll(self.stream,{'sequence':0,'head':GENESIS})
        self.path=Path(self.f.r.tmp.name)/'shared-grant-store';self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.f.r.anchor,bootstrap=True);self.addCleanup(lambda:self.journal.close())
        self.options=dict(journal=self.journal,authority=self.f.r.make_gate(),reserved_streams=(self.f.gate.journal.stream,self.f.journal.stream,self.f.s.journal.stream,self.f.r.registry.journal.stream),codec=self.f.r.providers.codec,resolve_scope=self.scope,issuer_spki=self.f.k.der,issuer_fingerprint=self.f.pin,require_issued_grant=self.issued,require_grant_access=self.access,clock=lambda:self.f.s.now,maximum_lifetime_seconds=60)
        self.store=Store(**self.options);self.publications=0
    def scope(self,*,evidence_ref,revision):
        return RecordScope(str(uuid.UUID(self.f.s.subject['account_ref'][:32])),str(uuid.uuid5(uuid.NAMESPACE_URL,'shared-grant:'+evidence_ref)),str(uuid.UUID('9'*32)),self.scope_revision,'connection')
    def authorize(self):
        if not self.allowed:raise RuntimeError('PRIVATE_AUTH_SENTINEL')
    def issued(self,*,grant,authorize):
        authorize()
        if not self.issued_allowed or grant!=self.grant:raise RuntimeError('PRIVATE_ISSUANCE_SENTINEL')
        p=grant['payload'];event=self.f.journal.current(Issuer.slot('grant',p['grant_ref']))
        if not event or event['binding_digest']!=digest(p):raise ValueError()
        expected=digest({'payload':p,'signature_sha256':hashlib.sha256(grant['signature']).hexdigest()})
        if not any(row.get('state')=='signed' and row.get('signature_digest')==expected for row in self.f.gate.journal._current()[2].values()):raise ValueError()
    def access(self,*,payload,operation,authorize):
        authorize();self.assertIn(operation,('publish','read'))
        if not self.access_allowed:raise RuntimeError('PRIVATE_ACCESS_SENTINEL')
        self.assertEqual(payload['target_account_ref'],self.f.s.target)
        if self.access_effect:self.access_effect()
    def publish(self,grant=None):
        if self.publications:self.store=Store(**{**self.options,'authority':self.f.r.make_gate()})
        self.publications+=1
        grant=self.grant if grant is None else grant
        plan=self.store.describe(grant=grant,intent_ref=secrets.token_hex(32))
        challenge,receipt=self.f.r.root(self.store.authority,plan)
        return self.store.publish(grant=grant,intent_ref=plan['intent_ref'],challenge=challenge,root_receipt=receipt)
    def read(self,ref_=None):return self.store.read_grant(evidence_ref=ref_ or self.grant['payload']['grant_ref'],authorize=self.authorize)
    def test_valid_encrypted_publication_and_read(self):
        receipt=self.publish();self.assertFalse(receipt['session_issued']);self.assertFalse(receipt['can_transact']);self.assertEqual(self.read(),self.grant)
        rows=self.journal._current()[2];text=str(rows);self.assertNotIn(self.grant['payload']['target_account_ref'],text);self.assertNotIn('signature',text);self.assertNotIn('payload',text);self.assertIn('ciphertext',text)
    def test_consumer_reads_only_protected_store(self):
        from shared_recovery_authorization import ProtectedSharedRecoveryAuthorization
        self.publish();s=self.f.s
        consumer=ProtectedSharedRecoveryAuthorization(**{**s.options,'issuer_spki':self.f.k.der,'issuer_fingerprint':self.f.pin,'read_grant':self.store.read_grant})
        self.assertFalse(consumer.consume(**s.args)['can_transact'])
        with self.assertRaises(CustodyDenied):consumer.consume(**s.args)
    def test_immutable_duplicate_publication(self):
        self.publish()
        with self.assertRaises(CustodyDenied):self.publish()
        self.assertEqual(self.read(),self.grant)
    def test_reopen_preserves_immutable_grant(self):
        self.publish();self.journal.close();self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.f.r.anchor)
        self.options['journal']=self.journal;self.store=Store(**self.options);self.assertEqual(self.read(),self.grant)
        with self.assertRaises(CustodyDenied):self.publish()
    def test_unknown_grant(self):
        with self.assertRaisesRegex(CustodyDenied,'^SHARED_GRANT_READ_DENIED_OR_UNCERTAIN$'):self.read()
    def test_swapped_reference(self):
        self.publish()
        with self.assertRaises(CustodyDenied):self.read(ref('other'))
    def test_wrong_signature(self):
        bad=copy.deepcopy(self.grant);bad['signature']=b'x'*64
        with self.assertRaises(CustodyDenied):self.publish(bad)
    def test_secret_field_denied(self):
        bad=copy.deepcopy(self.grant);bad['payload']['encrypted_key']='NEVER_STORE'
        with self.assertRaises(CustodyDenied):self.publish(bad)
        self.assertEqual(self.journal._current()[2],{})
    def test_uncommitted_issuance_denied(self):
        self.issued_allowed=False
        with self.assertRaises(CustodyDenied):self.publish()
    def test_access_denied_on_publish(self):
        self.access_allowed=False
        with self.assertRaises(CustodyDenied):self.publish()
    def test_access_denied_on_read(self):
        self.publish();self.access_allowed=False
        with self.assertRaises(CustodyDenied):self.read()
    def test_revoke_issuer_on_read(self):
        self.publish();self.issued_allowed=False
        with self.assertRaises(CustodyDenied):self.read()
    def test_expired_on_read(self):
        self.publish();self.f.s.now+=60
        with self.assertRaises(CustodyDenied):self.read()
    def test_clock_regression(self):
        self.publish();self.f.s.now-=1
        with self.assertRaises(CustodyDenied):self.read()
    def test_missing_current_caller(self):
        self.publish();self.allowed=False
        with self.assertRaises(CustodyDenied):self.read()
    def test_boolean_authorizer(self):
        self.publish()
        with self.assertRaises(CustodyDenied):self.store.read_grant(evidence_ref=self.grant['payload']['grant_ref'],authorize=lambda:True)
    def test_provider_substitution(self):
        self.publish();self.store.access=lambda **kw:None
        with self.assertRaises(CustodyDenied):self.read()
    def test_invalid_scope_revision(self):
        self.scope_revision=2
        with self.assertRaises(CustodyDenied):self.publish()
    def test_boolean_access_provider(self):
        self.store=Store(**{**self.options,'require_grant_access':lambda **kw:True})
        with self.assertRaises(CustodyDenied):self.publish()
    def test_revoked_during_read(self):
        self.publish();self.access_effect=lambda:setattr(self,'allowed',False)
        with self.assertRaises(CustodyDenied):self.read()
    def test_wrong_root_plan(self):
        ch,rc=self.f.r.root(self.f.gate,{'wrong':'plan'})
        with self.assertRaises(CustodyDenied):self.store.publish(grant=self.grant,intent_ref=ref('intent'),challenge=ch,root_receipt=rc)
    def test_invalid_constructor_pins(self):
        with self.assertRaises(CustodyDenied):Store(**{**self.options,'issuer_fingerprint':'0'*64})
    def test_uncertain_publication_never_becomes_readable(self):
        def fail_after_append():
            if self.journal.current(self.store.slot(self.grant['payload']['grant_ref'])) is not None:raise RuntimeError('PRIVATE_LOST_REPLY')
        self.access_effect=fail_after_append
        with self.assertRaises(CustodyDenied):self.publish()
        self.access_effect=None
        with self.assertRaises(CustodyDenied):self.read()
        with self.assertRaises(CustodyDenied):self.publish()
    def test_anchor_failure_denies_publication_and_read(self):
        anchor=self.journal.anchor
        class Broken:
            def read(_,stream):return anchor.read(stream)
            def compare_and_swap(_,stream,old,new):return False
        self.journal.anchor=Broken()
        with self.assertRaises(CustodyDenied):self.publish()
        with self.assertRaises(CustodyDenied):self.read()
    def test_cipher_substitution_denied(self):
        self.publish();codec=self.store.codec;original=codec.cipher
        try:
            codec.cipher=object()
            with self.assertRaises(CustodyDenied):self.read()
        finally:codec.cipher=original
    def test_durable_journal_tampering_denied(self):
        self.publish();self.journal.db.execute("UPDATE events SET payload='{}'")
        with self.assertRaises(CustodyDenied):self.read()
    def test_boolean_issuance_verifier_denied(self):
        self.store=Store(**{**self.options,'require_issued_grant':lambda **kw:True})
        with self.assertRaises(CustodyDenied):self.publish()
