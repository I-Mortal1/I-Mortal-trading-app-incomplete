"""Real account-core integration, synthetic issuer/email/notification/SNP providers."""
import hashlib
from pathlib import Path
import sys
import unittest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'components/tee-wallet-custody/tests'),str(ROOT/'components/tee-wallet-custody')]
import test_account_devices as base
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from recovery_authorization import ProtectedRecoveryAuthorization,DOMAIN


class AccountIntegration(base.AccountDevicesTests):
    def setUp(self):
        super().setUp()
        self.anchor.enroll('e'*64,{'sequence':0,'head':GENESIS})
        self.grants=AuthorizationJournal(Path(self.tmp.name)/'recovery-grants',stream='e'*64,anchor=self.anchor,bootstrap=True)
        self.addCleanup(self.grants.close)
        self.issuer=ec.generate_private_key(ec.SECP256R1())
        spki=self.issuer.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.issuer_pin=hashlib.sha256(spki).hexdigest()
        self.proofs={};self.notices=[];self.binding={'binding_digest':'a'*64,'revision':1}
        self.recovery=ProtectedRecoveryAuthorization(journal=self.grants,
            reserved_streams=(self.make_gate().journal.stream,self.registry.journal.stream,self.members.stream),
            issuer_spki=spki,issuer_fingerprint=self.issuer_pin,issuer_current=lambda **kw:None,
            read_grant=lambda **kw:self.proofs.get(kw['evidence_ref']),
            current_email_binding=lambda **kw:dict(self.binding),
            queue_notification=lambda **kw:self.notices.append(kw),clock=lambda:self.now,
            maximum_lifetime_seconds=300)

    def signed_operation(self,action,revision):
        service,args=self.prepare(action,revision,self.replacement)
        plan=args['plan'];row=self.registry._load(self.replacement)
        request_ref=plan['intent_ref'] if action=='request-recovery' else service._load(self.subject['account_ref'])[1]['pending']['request_ref']
        payload=dict(protocol='imortal-recovery-authorization-v1',issuer_fingerprint=self.issuer_pin,
            grant_ref=plan['evidence_ref'],subject_digest=digest(self.subject),registration_ref='7'*64,
            target_device_ref=self.replacement,target_fingerprint=row['public_key_fingerprint'],
            target_revision=row['revision'],action=action,plan_digest=digest(plan),recovery_ref=request_ref,
            email_binding_digest='a'*64,email_revision=1,issued_at=self.now,expires_at=self.now+60)
        r,s=decode_dss_signature(self.issuer.sign(DOMAIN+canonical(payload),ec.ECDSA(hashes.SHA256())))
        self.proofs[plan['evidence_ref']]={'payload':payload,'signature':r.to_bytes(32,'big')+s.to_bytes(32,'big')}
        return service,args

    def start_replacement(self):
        self.apply();self.apply('link',2,self.extra);old=self.session_binding();del self.keys[self.original]
        self.subject['device_ref']=self.replacement
        service,args=self.signed_operation('request-recovery',3)
        service.apply(**args)
        return old

    def test_two_signed_grants_recover_account_without_original_key(self):
        old=self.start_replacement();self.assertIsNone(self.login_evidence())
        self.now+=3600
        service,args=self.signed_operation('complete-recovery',4)
        result=service.apply(**args)
        self.assertTrue(self.login_evidence())
        self.assertTrue(result['wallet_recovery_required']);self.assertFalse(result['can_transact'])
        self.assertFalse(result['wallet_owner_changed']);self.assertFalse(result['session_issued'])
        self.assertEqual(len(self.notices),2)
        for ref in self.proofs:self.assertIsNotNone(self.grants.current(self.recovery.slot(ref)))
        with self.assertRaises(CustodyDenied):
            service.verify_session_membership(binding=old,registration_ref='7'*64,authorize=lambda:None)

    def test_changed_email_prevents_completion(self):
        self.start_replacement();self.now+=3600
        service,args=self.signed_operation('complete-recovery',4);self.binding['revision']=2
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertIsNone(self.login_evidence());self.assertEqual(self.members._current()[0],3)
        self.assertEqual(len(self.notices),1)

    def test_parent_commit_loss_does_not_restore_grant(self):
        self.start_replacement();self.now+=3600
        service,args=self.signed_operation('complete-recovery',4)
        original=self.members._append
        def lost(make):original(make);raise RuntimeError('PRIVATE_COMMIT_REPLY_SENTINEL')
        self.members._append=lost
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertIsNotNone(self.grants.current(self.recovery.slot(args['plan']['evidence_ref'])))
        with self.assertRaises(CustodyDenied):service.apply(**args)
        with self.assertRaises(CustodyDenied):self.login_evidence()


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(AccountIntegration(name) for name in (
        'test_two_signed_grants_recover_account_without_original_key',
        'test_changed_email_prevents_completion','test_parent_commit_loss_does_not_restore_grant'))
