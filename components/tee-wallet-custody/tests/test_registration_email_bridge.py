"""Actual email-HMAC -> registration commit composition; synthetic platform services."""
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock
import test_email_verification as email_fixture
import test_operation_boundary as root_fixture
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.email_verification import RegistrationEmailEvidence
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.private_records import RecordScope
from imortal_custody.registration_lifecycle import RegistrationLifecycle

class BridgeTests(unittest.TestCase):
    make_service=email_fixture.EmailTests.make_service
    request=email_fixture.EmailTests.request
    apply=email_fixture.EmailTests.apply
    def setUp(self):
        email_fixture.EmailTests.setUp(self)
        self.anchor.enroll('5'*64,{'sequence':0,'head':GENESIS})
        self.registration=AuthorizationJournal(Path(self.tmp.name)/'registration',stream='5'*64,anchor=self.anchor,bootstrap=True)
        provider=Mock();provider.verify.return_value=True
        self.reg=RegistrationLifecycle(journal=self.registration,authority=self.authority,codec=self.codec,
            resolve_scope=lambda account,revision:RecordScope(str(uuid.UUID('a'*32)),str(uuid.UUID('b'*32)),str(uuid.UUID('c'*32)),revision,'profile'),
            evidence_verifier=RegistrationEmailEvidence(email_directory=self.service,other_verifier=provider),clock=lambda:self.now)
    def tearDown(self):self.registration.close();email_fixture.EmailTests.tearDown(self)
    def reg_step(self,action,revision,evidence):
        self.counter+=1
        plan=self.reg.describe(subject=self.subject,registration_ref='7'*64,action=action,revision=revision,
            evidence_digest=digest(evidence),intent_ref=digest({'reg_intent':self.counter}))
        challenge=self.authority.issue(subject=self.subject,operation='record.write',resource_digest=digest(plan),workload_digest='2'*64,policy_revision=1,grant_revision=1)
        receipt=root_fixture.OperationTests.receipt(self,challenge)
        receipt['payload'].update(committed_at=self.now,expires_at=self.now+100)
        receipt['signature']=b64(self.key.sign(canonical(receipt['payload'])))
        return self.reg.apply(plan=plan,challenge=challenge,root_receipt=receipt,evidence=evidence)
    def proof(self):
        event=self.directory.current(self.service.slot(self.subject['account_ref']))
        return {'email_revision':event['revision'],'email_operation_id':event['operation_id']}
    def test_only_real_consumed_email_challenge_advances_registration(self):
        self.reg_step('begin',1,{'bootstrap_ref':'1'*64})
        self.apply('register',1)
        with self.assertRaises(CustodyDenied):self.reg_step('verify-email',2,self.proof())
        self.apply('verify',2)
        result=self.reg_step('verify-email',2,self.proof())
        self.assertEqual(result['status'],'email-verified');self.assertFalse(result['can_transact'])
    def test_browser_flags_stale_revision_or_wrong_commit_cannot_advance(self):
        self.reg_step('begin',1,{'bootstrap_ref':'1'*64});self.apply('register',1);self.apply('verify',2)
        for evidence in [{'email_verified':True},{**self.proof(),'email_revision':1},
                         {**self.proof(),'email_operation_id':'1'*64}]:
            with self.assertRaises(CustodyDenied):self.reg_step('verify-email',2,evidence)
        self.assertEqual(self.reg_step('verify-email',2,self.proof())['status'],'email-verified')

if __name__=='__main__':unittest.main()
