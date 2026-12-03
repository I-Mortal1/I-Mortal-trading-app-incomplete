"""Signed proofs and anchored spend journal; synthetic native/root/mail providers."""
import copy,hashlib,json,secrets,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from shared_recovery_authorization import ProtectedSharedRecoveryAuthorization,DOMAIN

def ref(label):return hashlib.sha256(label.encode()).hexdigest()
class Anchor:
    def __init__(self,stream):self.row={stream:{'sequence':0,'head':GENESIS}};self.allowed=True
    def read(self,stream):return copy.deepcopy(self.row[stream])
    def compare_and_swap(self,stream,old,new):
        if not self.allowed or self.row[stream]!=old:return False
        self.row[stream]=copy.deepcopy(new);return True

class SharedRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.stream=ref('stream');self.anchor=Anchor(self.stream);self.path=Path(self.temp.name)/'spent';self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.anchor,bootstrap=True);self.addCleanup(lambda:self.journal.close())
        self.key=ec.generate_private_key(ec.SECP256R1());self.spki=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo);self.pin=hashlib.sha256(self.spki).hexdigest();self.now=10000;self.allowed=True;self.helper_allowed=True;self.factor_allowed=True;self.issuer_allowed=True;self.notices=[];self.factor_effect=None
        self.subject={k:ref('helper-'+k) for k in ('account_ref','device_ref','session_ref','grant_ref')};self.target=ref('affected-account');self.registration=ref('affected-registration');self.replacement={'device_ref':ref('new-affected-device'),'fingerprint':ref('new-affected-key'),'host_ref':ref('new-affected-host'),'revision':1};self.pending={'request_ref':ref('recovery'),'requested_at':self.now,'not_before':self.now+86400,'expires_at':self.now+172800}
        self.rel={'relationship_ref':ref('relationship'),'revision':1,'epoch':1,'status':'active','target_account_ref':self.target,'helper_account_ref':self.subject['account_ref'],'target_registration_ref':self.registration,'helper_registration_ref':ref('helper-registration'),'helper_device_ref':self.subject['device_ref'],'helper_host_ref':ref('helper-host'),'withdrawal_threshold':2,'recovery_scope':'account-and-wallet','wallet_ref':ref('shared-wallet'),'policy_digest':ref('shared-policy')}
        self.emails={self.target:{'binding_digest':ref('target-mail'),'revision':1},self.subject['account_ref']:{'binding_digest':ref('helper-mail'),'revision':1}}
        self.args=dict(subject=self.subject,target_account_ref=self.target,target_registration_ref=self.registration,replacement=self.replacement,pending=self.pending,relationship_ref=self.rel['relationship_ref'],action='request-recovery',plan_digest=ref('plan'),evidence_ref=ref('grant'),authorize=self.authorize)
        self.payload=dict(protocol='imortal-shared-recovery-authorization-v1',issuer_fingerprint=self.pin,grant_ref=self.args['evidence_ref'],subject_digest=digest(self.subject),target_account_ref=self.target,target_registration_ref=self.registration,relationship_ref=self.rel['relationship_ref'],relationship_revision=1,relationship_epoch=1,helper_account_ref=self.subject['account_ref'],helper_device_ref=self.subject['device_ref'],replacement_device_ref=self.replacement['device_ref'],replacement_fingerprint=self.replacement['fingerprint'],replacement_host_ref=self.replacement['host_ref'],replacement_revision=1,action='request-recovery',plan_digest=self.args['plan_digest'],recovery_ref=self.pending['request_ref'],wallet_ref=self.rel['wallet_ref'],policy_digest=self.rel['policy_digest'],target_email_binding_digest=self.emails[self.target]['binding_digest'],target_email_revision=1,helper_email_binding_digest=self.emails[self.subject['account_ref']]['binding_digest'],helper_email_revision=1,independent_factor_ref=ref('independent-factor'),requested_at=self.pending['requested_at'],not_before=self.pending['not_before'],recovery_expires_at=self.pending['expires_at'],issued_at=self.now,expires_at=self.now+60)
        self.sign();self.options=dict(journal=self.journal,reserved_streams=(ref('a'),ref('b'),ref('c')),issuer_spki=self.spki,issuer_fingerprint=self.pin,read_grant=self.read,issuer_current=self.issuer,current_relationship=self.relationship,current_email_binding=self.email,require_helper_device=self.helper,require_independent_target_proof=self.factor,queue_notifications=self.notify,clock=lambda:self.now,maximum_lifetime_seconds=300,minimum_delay_seconds=86400);self.service=ProtectedSharedRecoveryAuthorization(**self.options)
    def authorize(self):
        if not self.allowed:raise RuntimeError('PRIVATE_ROOT_SENTINEL')
    def read(self,**kw):return copy.deepcopy(self.proof)
    def issuer(self,**kw):
        self.assertEqual(kw['purpose'],'shared-account-recovery-authorization')
        if not self.issuer_allowed:raise RuntimeError('PRIVATE_ISSUER_SENTINEL')
    def relationship(self,**kw):return copy.deepcopy(self.rel)
    def email(self,**kw):return copy.deepcopy(self.emails[kw['account_ref']])
    def helper(self,**kw):
        if not self.helper_allowed:raise RuntimeError('PRIVATE_DEVICE_SENTINEL')
    def factor(self,**kw):
        self.assertEqual(kw['account_ref'],self.target);self.assertEqual(kw['replacement'],self.replacement)
        if not self.factor_allowed:raise RuntimeError('PRIVATE_FACTOR_SENTINEL')
        if self.factor_effect:self.factor_effect()
    def notify(self,**kw):self.notices.append(kw)
    def sign(self,key=None):
        r,s=decode_dss_signature((key or self.key).sign(DOMAIN+canonical(self.payload),ec.ECDSA(hashes.SHA256())));self.proof={'payload':copy.deepcopy(self.payload),'signature':r.to_bytes(32,'big')+s.to_bytes(32,'big')}
    def consume(self):return self.service.consume(**self.args)
    def deny(self):
        with self.assertRaisesRegex(CustodyDenied,'^SHARED_RECOVERY_AUTHORIZATION_DENIED_OR_UNCERTAIN$'):self.consume()
    def spent(self):return self.journal.current(self.service.slot('factor',self.payload['independent_factor_ref'])) is not None
    def test_valid_receipt_is_not_session_or_funds_authority(self):
        result=self.consume();self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact']);self.assertTrue(self.spent());self.assertEqual(self.notices[0]['account_refs'],(self.target,self.subject['account_ref']));self.assertNotIn('fingerprint',json.dumps(result))
    def test_replay_is_denied(self):self.consume();self.deny()
    def test_spend_survives_reopen(self):
        self.consume();self.journal.close();self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.anchor);self.service=ProtectedSharedRecoveryAuthorization(**{**self.options,'journal':self.journal});self.deny()
    def test_new_grant_cannot_reuse_independent_factor(self):
        self.consume();self.args['evidence_ref']=ref('new-grant');self.payload['grant_ref']=self.args['evidence_ref'];self.sign();self.deny()
    def test_same_account_is_not_a_cross_account_helper(self):self.args['target_account_ref']=self.subject['account_ref'];self.deny()
    def test_same_helper_device_cannot_be_replacement(self):self.replacement['device_ref']=self.subject['device_ref'];self.deny()
    def test_same_physical_helper_host_cannot_be_replacement(self):self.replacement['host_ref']=self.rel['helper_host_ref'];self.deny()
    def test_swapped_target_account_is_denied(self):self.args['target_account_ref']=ref('other');self.deny()
    def test_wrong_relationship_direction_is_denied(self):self.rel['helper_account_ref']=self.target;self.deny()
    def test_revoked_relationship_is_denied(self):self.rel['status']='revoked';self.deny()
    def test_stale_relationship_epoch_is_denied(self):self.rel['epoch']=2;self.deny()
    def test_stale_relationship_revision_is_denied(self):self.rel['revision']=2;self.deny()
    def test_one_of_two_policy_is_denied(self):self.rel['withdrawal_threshold']=1;self.deny()
    def test_wallet_only_consent_cannot_recover_login(self):self.rel['recovery_scope']='wallet-only';self.deny()
    def test_helper_email_cannot_replace_target_email(self):self.payload['target_email_binding_digest']=self.emails[self.subject['account_ref']]['binding_digest'];self.sign();self.deny()
    def test_email_revision_change_is_denied(self):self.emails[self.target]['revision']=2;self.deny()
    def test_missing_independent_factor_is_denied(self):self.factor_allowed=False;self.deny();self.assertFalse(self.spent())
    def test_missing_helper_device_proof_is_denied(self):self.helper_allowed=False;self.deny()
    def test_forged_signature_is_denied(self):self.sign(ec.generate_private_key(ec.SECP256R1()));self.deny()
    def test_expired_grant_is_denied(self):self.now+=60;self.deny()
    def test_future_grant_is_denied(self):self.payload['issued_at']+=1;self.sign();self.deny()
    def test_shortened_recovery_delay_is_denied(self):self.pending['not_before']=self.now+60;self.deny()
    def test_completion_before_deadline_is_denied(self):self.args['action']='complete-recovery';self.payload['action']='complete-recovery';self.sign();self.deny()
    def test_completion_at_deadline_requires_fresh_grant(self):
        self.now=self.pending['not_before'];self.args['action']='complete-recovery';self.payload.update(action='complete-recovery',issued_at=self.now,expires_at=self.now+60);self.sign();self.assertFalse(self.consume()['can_transact'])
    def test_changed_wallet_is_denied(self):self.rel['wallet_ref']=ref('other-wallet');self.deny()
    def test_changed_recovery_time_is_denied(self):self.pending['not_before']+=1;self.deny()
    def test_root_revocation_is_denied(self):self.allowed=False;self.deny()
    def test_issuer_revocation_is_denied(self):self.issuer_allowed=False;self.deny()
    def test_relationship_revocation_during_factor_is_denied(self):self.factor_effect=lambda:self.rel.update(status='revoked');self.deny();self.assertFalse(self.spent())
    def test_email_change_during_factor_is_denied(self):self.factor_effect=lambda:self.emails[self.target].update(revision=2);self.deny();self.assertFalse(self.spent())
    def test_extra_secret_fields_are_denied(self):self.proof['payload']['encrypted_private_key']='PRIVATE_SECRET_SENTINEL';self.deny()
    def test_notification_failure_stays_spent(self):
        def fail(**kw):raise RuntimeError('PRIVATE_SMTP_SENTINEL')
        self.service=ProtectedSharedRecoveryAuthorization(**{**self.options,'queue_notifications':fail});self.deny();self.assertTrue(self.spent());self.deny()
    def test_replacing_pinned_provider_is_denied(self):self.service.factor=lambda **kw:None;self.deny()
    def test_anchor_failure_never_returns_authority(self):self.anchor.allowed=False;self.deny()
    def test_accepting_boolean_authorizer_is_denied(self):self.args['authorize']=lambda:True;self.deny()
    def test_missing_providers_are_denied(self):
        with self.assertRaises(CustodyDenied):ProtectedSharedRecoveryAuthorization(**{**self.options,'require_independent_target_proof':None})

    def test_boolean_email_revision_is_not_integer_one(self):self.emails[self.target]['revision']=True;self.deny()
    def test_relationship_type_change_during_factor_is_denied(self):self.factor_effect=lambda:self.rel.update(epoch=True);self.deny();self.assertFalse(self.spent())
