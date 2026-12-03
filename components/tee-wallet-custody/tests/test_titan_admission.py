"""Local AEAD/journals with synthetic root completion; no production attestation."""
from copy import deepcopy
from pathlib import Path
import unittest
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.titan_admission import ProtectedTitanMailboxAdmission, completion_digest
from imortal_custody.titan_authority import describe, actor_policy_digest
import test_titan_enrollment as enrollment

class Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = enrollment.Tests('test_parent_denial')
        self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        f=self.fixture; self.request=f.request; self.scope=f.scope
        self.root=AuthorizationJournal(Path(f.tmp.name)/'root',stream='d'*64,anchor=enrollment.Anchor(),bootstrap=True)
        self.admission_journal=AuthorizationJournal(Path(f.tmp.name)/'admission',stream='e'*64,anchor=enrollment.Anchor(),bootstrap=True)
        self.addCleanup(self.root.close);self.addCleanup(self.admission_journal.close)
        self.admission=ProtectedTitanMailboxAdmission(records=f.records,registry_journal=f.journal,
            journal=self.admission_journal,root_journal=self.root)
        self.subject={k:str(i)*64 for i,k in enumerate(('account_ref','device_ref','session_ref','grant_ref'),1)}
        self.actors=dict(enroll=digest(self.subject),revoke=digest(self.subject),release='8'*64)
        self.policy='9'*64
    def commit(self):
        self.fixture.enroll()
        plan=describe(request=self.request,scope=self.scope,action='enroll',intent_ref='7'*64,
            actor_policy=actor_policy_digest(self.policy,self.actors))
        scope=dict(subject=self.subject,operation='record.write',resource_digest=digest(plan),
            workload_digest='6'*64,policy_digest=self.policy,policy_revision=1,grant_revision=1)
        return dict(plan=plan,root_scope=scope,root_request_id='f'*64,root_stream=self.root.stream,
            snapshot=self.admission.snapshot(self.request,self.scope))
    def complete(self,commit):
        self.root._append(lambda state:dict(request_id=commit['root_request_id'],state='signed',
            request_digest=digest(commit['root_scope']),signature_digest=completion_digest(commit)))
    def publish(self,commit,**kw):
        return self.admission.publish(request=self.request,scope=self.scope,commit=commit,
            root_policy=self.policy,actors=self.actors,authorize=kw.get('authorize',lambda:True))
    def validate(self):
        return self.admission.validate(request=self.request,scope=self.scope,root_policy=self.policy,actors=self.actors)
    def test_missing_admission_denies(self):
        c=self.commit();self.complete(c)
        with self.assertRaises(CustodyDenied):self.validate()
    def test_uncompleted_root_denies(self):
        with self.assertRaises(CustodyDenied):self.publish(self.commit())
    def test_completed_publication_and_idempotent_reconciliation(self):
        c=self.commit();self.complete(c)
        self.assertTrue(self.publish(c));self.assertTrue(self.publish(c));self.assertTrue(self.validate())
    def test_revocation_denies(self):
        c=self.commit();self.complete(c);self.publish(c)
        self.fixture.registry.revoke(request=self.request,authorize=lambda:True)
        with self.assertRaises(CustodyDenied):self.validate()
    def test_root_rollback_denies(self):
        c=self.commit();self.complete(c);self.publish(c);self.root.db.execute('DELETE FROM events')
        with self.assertRaises(CustodyDenied):self.validate()
    def test_data_rollback_denies(self):
        c=self.commit();self.complete(c);self.publish(c);self.fixture.data.db.execute('DELETE FROM events')
        with self.assertRaises(CustodyDenied):self.validate()
    def test_modified_commit_denies(self):
        c=self.commit();self.complete(c)
        for key,value in [('root_stream','0'*64),('root_request_id','0'*64),('snapshot',{})]:
            bad=deepcopy(c);bad[key]=value
            with self.assertRaises(CustodyDenied):self.publish(bad)
    def test_denied_caller_cannot_publish(self):
        c=self.commit();self.complete(c)
        with self.assertRaises(CustodyDenied):self.publish(c,authorize=lambda:False)
        with self.assertRaises(CustodyDenied):self.validate()
    def test_ambiguous_authorization_denies(self):
        c=self.commit();self.complete(c)
        for value in (None, 1, 'approved'):
            with self.assertRaises(CustodyDenied):self.publish(c,authorize=lambda:value)
    def test_authorization_lost_during_publication_denies(self):
        c=self.commit();self.complete(c);calls=[0]
        def current():
            calls[0]+=1
            return calls[0]<3
        with self.assertRaises(CustodyDenied):self.publish(c,authorize=current)
        with self.assertRaises(CustodyDenied):self.validate()
    def test_uncertain_admission_anchor_denies(self):
        c=self.commit();self.complete(c);self.admission_journal.anchor.reject=True
        with self.assertRaises(CustodyDenied):self.publish(c)
        self.admission_journal.anchor.reject=False
        with self.assertRaises(CustodyDenied):self.validate()
    def test_changed_policy_denies(self):
        c=self.commit();self.complete(c);self.publish(c);self.policy='0'*64
        with self.assertRaises(CustodyDenied):self.validate()
    def test_method_rebinding_denies(self):
        c=self.commit();self.complete(c);self.publish(c);self.root.current=lambda slot:None
        with self.assertRaises(CustodyDenied):self.validate()
    def test_no_plaintext_credentials_in_admission(self):
        c=self.commit();self.complete(c);self.publish(c)
        raw=self.admission_journal.db.execute('SELECT payload FROM events').fetchone()[0]
        self.assertNotIn('SYNTHETIC_MAIL_ONLY',raw);self.assertNotIn('password',raw)
    def test_alias_journal_denies(self):
        with self.assertRaises(CustodyDenied):
            ProtectedTitanMailboxAdmission(records=self.fixture.records,registry_journal=self.fixture.journal,
                journal=self.root,root_journal=self.root)

if __name__=='__main__':unittest.main()
