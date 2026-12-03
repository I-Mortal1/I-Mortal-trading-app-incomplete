"""Software attestation fixtures only; no real user consent or fees collected."""
import re
import unittest
import uuid
from pathlib import Path
from dataclasses import replace
from unittest.mock import Mock,patch
import test_registration_composition as composed
import test_operation_boundary as roots
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.private_records import RecordScope
from imortal_custody.registration_composition import ProtectedRegistrationFactory
from imortal_custody.registration_risk_policy import VERSION as RISK_VERSION, DIGEST as RISK_DIGEST, TEXT as RISK_TEXT
from imortal_custody.registration_consent import ProtectedRegistrationConsent,RegistrationConsentEvidence,POLICY_VERSION,POLICY_TEXT,POLICY_DIGEST


class ConsentTests(unittest.TestCase):
    setUpClass=composed.CompositionTests.__dict__['setUpClass']
    collect=composed.CompositionTests.collect
    make_gate=composed.CompositionTests.make_gate
    perform=composed.CompositionTests.perform
    lifecycle=composed.CompositionTests.lifecycle
    def setUp(self):
        composed.CompositionTests.setUp(self)
        self.anchor.enroll('7'*64,{'sequence':0,'head':GENESIS})
        self.consents=AuthorizationJournal(Path(self.tmp.name)/'consent',stream='7'*64,anchor=self.anchor,bootstrap=True)
        self.admission=Mock();self.admission.verify_acceptance.return_value=True;self.admission.is_current.return_value=True
        self.consent=self.service()
    def service(self):
        return ProtectedRegistrationConsent(journal=self.consents,authority=self.make_gate(),codec=self.providers.codec,
            resolve_scope=lambda a,r:RecordScope(str(uuid.UUID(a[:32])),str(uuid.uuid5(uuid.NAMESPACE_URL,'consent:'+a)),
                str(uuid.UUID('8'*32)),r,'profile'),admission=self.admission,clock=lambda:self.now,bootstrap_validity_seconds=60)
    def tearDown(self):self.consents.close();composed.CompositionTests.tearDown(self)
    def prepare(self,action='accept',**changed):
        self.count+=1;service=self.service()
        args=dict(subject=self.subject,registration_ref='7'*64,action=action,intent_ref=digest({'consent':self.count}),
            acceptance_ref='8'*64,accepted=action=='accept',policy_version=POLICY_VERSION,policy_digest=POLICY_DIGEST,risk_accepted=action=='accept',risk_version=RISK_VERSION,risk_digest=RISK_DIGEST)
        args.update(changed);plan=service.describe(**args)
        challenge=service.authority.issue(subject=self.subject,operation='record.read' if action=='read' else 'record.write',
            resource_digest=digest(plan),workload_digest='c'*64,policy_revision=1,grant_revision=1)
        receipt=roots.OperationTests.receipt(self,challenge);receipt['payload']['workload_digest']='c'*64
        receipt['signature']=b64(self.key.sign(canonical(receipt['payload'])))
        return service,dict(plan=plan,challenge=challenge,root_receipt=receipt)
    def accept(self):
        service,request=self.prepare();return service.apply(**request)
    def evidence(self):
        event=self.consents.current(self.consent.slot(self.subject['account_ref']))
        return {'consent_revision':1,'consent_operation_id':event['operation_id']}
    def bridge(self,evidence=None):
        return RegistrationConsentEvidence(consent=self.consent).verify(action='begin',subject=self.subject,
            registration_ref='7'*64,evidence=evidence or self.evidence(),previous_status=None,now=self.now,authorize=lambda:None)
    def test_public_policy_matches_existing_cs_and_ui_policy_exactly(self):
        root=Path(__file__).resolve().parents[3]
        source=(root/'components/account-authentication/PlatformTradeFeePolicy.cs').read_text()
        self.assertEqual(re.search(r'public const string Text = "([^"]+)";',source).group(1),POLICY_TEXT)
        self.assertEqual(re.search(r'public const string Version = "([^"]+)";',source).group(1),POLICY_VERSION)
        ui=(root/'components/account-authentication-host/wwwroot/trade-fee-policy.mjs').read_text()
        self.assertIn(POLICY_DIGEST,ui)
        self.assertIn('Manual Swap, Buy, Sell, Receive and Send actions',POLICY_TEXT)
    def test_accept_is_encrypted_restart_safe_and_never_spending_authority(self):
        result=self.accept();self.assertTrue(self.bridge())
        self.assertFalse(result['can_transact']);self.assertFalse(result['session_issued']);self.assertFalse(result['fee_collection_enabled'])
        self.consents.close();self.consents=AuthorizationJournal(Path(self.tmp.name)/'consent',stream='7'*64,anchor=self.anchor)
        self.consent=self.service();self.assertTrue(self.bridge())
        service,request=self.prepare('read');self.assertTrue(service.apply(**request)['accepted'])
        self.assertNotIn(POLICY_VERSION.encode(),(Path(self.tmp.name)/'consent').read_bytes())
    def test_unchecked_stale_or_mutated_policy_cannot_be_accepted(self):
        for changed in [dict(accepted=False),dict(policy_version='old'),dict(policy_digest='0'*64),dict(risk_accepted=False),dict(risk_version='old'),dict(risk_digest='0'*64)]:
            with self.assertRaises(CustodyDenied):self.prepare(**changed)
        service,request=self.prepare();request['plan']['accepted']=False
        with self.assertRaises(CustodyDenied):service.apply(**request)
        self.assertEqual(self.consents._current()[0],0)
    def test_signed_flag_without_current_admission_is_denied(self):
        self.admission.verify_acceptance.return_value=False
        with self.assertRaises(CustodyDenied):self.accept()
        self.admission.verify_acceptance.return_value=True;self.consent.admission=None
        service,request=self.prepare();service.admission=None
        with self.assertRaises(CustodyDenied):service.apply(**request)
        self.assertEqual(self.consents._current()[0],0)
    def test_replay_reacceptance_and_cross_account_reuse_are_denied(self):
        service,request=self.prepare();service.apply(**request)
        with self.assertRaises(CustodyDenied):service.apply(**request)
        with self.assertRaises(CustodyDenied):self.accept()
        self.subject['account_ref']='9'*64
        with self.assertRaises(CustodyDenied):self.accept()
    def test_expired_revoked_or_foreign_binding_cannot_begin(self):
        self.accept();self.admission.is_current.return_value=False;self.assertFalse(self.bridge())
        self.admission.is_current.return_value=True;self.now=1060;self.assertFalse(self.bridge())
        self.now=1000;self.subject['device_ref']='9'*64;self.assertFalse(self.bridge())
    def test_browser_boolean_or_wrong_commit_is_not_bootstrap_evidence(self):
        self.accept()
        for evidence in [{'accepted':True},{'consent_revision':1,'consent_operation_id':'0'*64}]:
            self.assertFalse(self.bridge(evidence))
    def test_real_factory_begin_requires_committed_consent_bridge(self):
        providers=replace(self.providers,bootstrap_wallet_verifier=RegistrationConsentEvidence(consent=self.consent,
            other_verifier=self.providers.bootstrap_wallet_verifier))
        old=self.factory;self.factory=ProtectedRegistrationFactory(**{**self.kwargs,'providers':providers});old.close()
        with self.assertRaises(CustodyDenied):self.lifecycle('begin',1,{'accepted':True})
        self.accept();result=self.lifecycle('begin',1,self.evidence())
        self.assertEqual(result['status'],'pending-email');self.assertFalse(result['can_transact'])
    def test_channel_loss_during_acceptance_blocks_encryption_and_commit(self):
        def revoke(**kw):self.channel.current_spki_digest.return_value='0'*64;return True
        self.admission.verify_acceptance.side_effect=revoke
        with self.assertRaises(CustodyDenied):self.accept()
        self.release.release_record_dek.assert_not_called();self.assertEqual(self.consents._current()[0],0)
    def test_uncertain_consent_commit_is_not_current_or_automatically_replaced(self):
        original=self.anchor.compare_and_swap
        self.anchor.compare_and_swap=lambda stream,*args:False if stream=='7'*64 else original(stream,*args)
        with self.assertRaises(CustodyDenied):self.accept()
        with self.assertRaises(CustodyDenied):self.bridge()
        with self.assertRaises(CustodyDenied):self.accept()

    def test_risk_agreement_matches_server_and_ui_and_is_bound_to_admission(self):
        root=Path(__file__).resolve().parents[3]
        import json
        cs=(root/'components/account-authentication/RegistrationRiskPolicy.cs').read_text()
        encoded=re.search(r'public const string Text = ("(?:[^"\\]|\\.)*");',cs).group(1)
        self.assertEqual(json.loads(encoded),RISK_TEXT)
        ui=(root/'components/account-authentication-host/wwwroot/registration-risk-policy.mjs').read_text()
        self.assertIn(RISK_DIGEST,ui)
        self.accept()
        self.assertEqual(self.admission.verify_acceptance.call_args.kwargs['risk_digest'],RISK_DIGEST)
        self.assertTrue(self.bridge())
        self.assertEqual(self.admission.is_current.call_args.kwargs['risk_digest'],RISK_DIGEST)
