"""Real software signatures/checkpoints; SNP/key/deployment providers synthetic."""
import copy,secrets,unittest,base64
from pathlib import Path
from unittest.mock import Mock
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import test_initial_session as fixture
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.device_wallet_binding import ProtectedDeviceWalletBindings

class Tests(fixture.InitialSessionTests):
    def setUp(self):
        super().setUp();self.anchor.enroll('0'*64,dict(sequence=0,head=GENESIS))
        self.wallet_journal=AuthorizationJournal(Path(self.tmp.name)/'wallet-bindings',stream='0'*64,anchor=self.anchor,bootstrap=True)
        self.approval=ec.generate_private_key(ec.SECP256R1())
        self.wallet_keys=Mock();self.wallet_keys.verify_owner_and_approval.return_value=True;self.wallet_keys.is_current.return_value=True
        self.deployment=Mock();self.deployment.verify_public_deployment.return_value=True
        self.profile=dict(chain_id=8453,network_set='mainnet',factory_address='0x'+'1'*40,
            factory_code_hash='2'*64,wallet_release_digest='3'*64,recovery_policy_digest='4'*64)
    def tearDown(self):self.wallet_journal.close();super().tearDown()
    @staticmethod
    def spki(key):return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    def controller(self):
        return ProtectedDeviceWalletBindings(authority=self.make_gate(),journal=self.wallet_journal,registry=self.registry,
            lifecycle=self.factory.request()._services['lifecycle'],deployment_profile=self.profile,
            key_attestation=self.wallet_keys,deployment_verifier=self.deployment,clock=lambda:self.now)
    def wallet_request(self,action='reserve',evidence=None):
        controller=self.controller();old=controller._load(self.subject['account_ref'])
        evidence=({'synthetic_key_attestation':'not-hardware'} if action=='reserve' else
            dict(wallet_address='0x'+'4'*40,transaction_hash='5'*64,block_hash='6'*64,block_number=123)
            if action=='confirm' else {}) if evidence is None else evidence
        plan=controller.describe(subject=self.subject,registration_ref='7'*64,action=action,
            owner_spki=self.spki(self.keys[self.original]),approval_spki=self.spki(self.approval),
            expected_commit='0'*64 if action=='reserve' else digest(old),evidence_digest=digest(evidence),intent_ref=secrets.token_hex(32))
        challenge,receipt=self.root(controller.authority,plan,'record.read' if action=='read' else 'record.write')
        args=dict(plan=plan,challenge=challenge,root_receipt=receipt,evidence=evidence)
        if action=='reserve':
            args['owner_signature']=self.sign(self.keys[self.original],controller.proof_message(plan,challenge,'owner'))
            args['approval_signature']=self.sign(self.approval,controller.proof_message(plan,challenge,'approval'))
        return controller,args
    def wallet(self,action='reserve',**kw):
        controller,args=self.wallet_request(action,**kw);return controller.apply(**args)
    def test_reserve_confirm_restart_public_keys_only(self):
        reserved=self.wallet();self.assertEqual(reserved['status'],'reserved');self.assertIsNone(reserved['wallet_address'])
        confirmed=self.wallet('confirm');self.assertEqual(confirmed['status'],'confirmed')
        for key in ('can_transact','owner_key_server_generated','session_issued'):self.assertFalse(confirmed[key])
        self.wallet_journal.close();self.wallet_journal=AuthorizationJournal(Path(self.tmp.name)/'wallet-bindings',stream='0'*64,anchor=self.anchor)
        self.assertEqual(self.wallet('read'),confirmed)
        for key in (self.keys[self.original],self.approval):
            private=key.private_numbers().private_value.to_bytes(32,'big')
            for path in Path(self.tmp.name).glob('wallet-bindings*'):self.assertNotIn(private,path.read_bytes())
    def test_duplicate_reservation_and_root_replay(self):
        c,args=self.wallet_request();c.apply(**args)
        with self.assertRaises(CustodyDenied):c.apply(**args)
        with self.assertRaises(CustodyDenied):self.wallet()
    def test_competing_reservation_cannot_overwrite_winner(self):
        first,args=self.wallet_request();second,other=self.wallet_request()
        def compete(**kw):
            self.wallet_keys.verify_owner_and_approval.side_effect=None
            second.apply(**other);return True
        self.wallet_keys.verify_owner_and_approval.side_effect=compete
        with self.assertRaises(CustodyDenied):first.apply(**args)
        self.assertEqual(self.controller()._load(self.subject['account_ref'])['operation_id'],other['challenge']['request_id'])
    def test_owner_approval_proofs_and_roles(self):
        for mutate in ('owner','approval','swap'):
            c,args=self.wallet_request()
            if mutate=='swap':args['owner_signature'],args['approval_signature']=args['approval_signature'],args['owner_signature']
            else:args[mutate+'_signature']=bytes(64)
            with self.assertRaises(CustodyDenied):c.apply(**args)
        self.wallet_keys.verify_owner_and_approval.assert_not_called()
    def test_native_key_attestation_required(self):
        self.wallet_keys.verify_owner_and_approval.return_value=False
        with self.assertRaises(CustodyDenied):self.wallet()
        self.assertIsNone(self.controller()._load(self.subject['account_ref']))
    def test_secret_evidence_denied_before_provider(self):
        c,args=self.wallet_request(evidence={'nested':{'encrypted_private_key':'DO_NOT_TRANSPORT'}})
        with self.assertRaises(CustodyDenied):c.apply(**args)
        self.wallet_keys.verify_owner_and_approval.assert_not_called()
    def test_wrong_owner_and_changed_approval(self):
        self.original=self.extra
        with self.assertRaises(CustodyDenied):self.wallet()
        self.original=self.subject['device_ref'];self.wallet();self.approval=ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(CustodyDenied):self.wallet('confirm')
    def test_disabled_registration_and_device_revocation(self):
        self.wallet();self.providers.platform_attestation.is_current.return_value=False
        with self.assertRaises(CustodyDenied):self.wallet('confirm')
        self.providers.platform_attestation.is_current.return_value=True
        self.providers.bootstrap_wallet_verifier.other.verify.side_effect=lambda **kw:kw['action']=='disable'
        self.lifecycle('disable',4,{})
        with self.assertRaises(CustodyDenied):self.wallet('confirm')
    def test_snp_loss_during_key_attestation(self):
        def lose(**kw):self.trusted=False;return True
        self.wallet_keys.verify_owner_and_approval.side_effect=lose
        with self.assertRaises(CustodyDenied):self.wallet()
        self.trusted=True;self.assertIsNone(self.controller()._load(self.subject['account_ref']))
    def test_deployment_verification_required(self):
        self.wallet();self.deployment.verify_public_deployment.return_value=False
        with self.assertRaises(CustodyDenied):self.wallet('confirm')
        self.assertEqual(self.controller()._load(self.subject['account_ref'])['state'],'device-wallet-reserved')
    def test_wallet_key_revocation_blocks_confirmation(self):
        self.wallet();self.wallet_keys.is_current.return_value=False
        with self.assertRaises(CustodyDenied):self.wallet('confirm')
        self.deployment.verify_public_deployment.assert_not_called()
    def test_malformed_deployment_and_pending_read(self):
        result=self.wallet();self.assertEqual(self.wallet('read'),result)
        for evidence in [dict(wallet_ready=True),dict(wallet_address='0x'+'0'*40,transaction_hash='5'*64,block_hash='6'*64,block_number=1)]:
            with self.assertRaises(CustodyDenied):self.wallet('confirm',evidence=evidence)
        self.deployment.verify_public_deployment.assert_not_called()
    def test_uncertain_checkpoint_blocks_publication(self):
        original=self.anchor.compare_and_swap
        self.anchor.compare_and_swap=lambda stream,*args:False if stream=='0'*64 else original(stream,*args)
        with self.assertRaises(CustodyDenied):self.wallet()
        with self.assertRaises(CustodyDenied):self.controller()._load(self.subject['account_ref'])
    def test_foreign_reserved_keys_and_address_cannot_be_reassigned(self):
        self.wallet();old=self.controller()._load(self.subject['account_ref'])
        competing=copy.deepcopy(old);competing['request_id']='a'*64
        competing['binding']['account_ref']='a'*64;competing['binding']['device_ref']='b'*64
        competing['state']='device-wallet-confirmed';competing['wallet_address']='0x'+'4'*40
        # A synthetic foreign reservation retains its claim even if uncertain.
        self.wallet_journal._append(lambda _:competing)
        with self.assertRaises(CustodyDenied):self.wallet('confirm')
    def test_owner_and_approval_cannot_be_same_key(self):
        self.approval=self.keys[self.original]
        with self.assertRaises(CustodyDenied):self.wallet_request()
    def test_plain_authority_rejected(self):
        with self.assertRaises(CustodyDenied):ProtectedDeviceWalletBindings(authority=self.authority,journal=self.wallet_journal,
            registry=self.registry,lifecycle=self.factory.request()._services['lifecycle'],deployment_profile=self.profile,
            key_attestation=self.wallet_keys,deployment_verifier=self.deployment,clock=lambda:self.now)

    def test_wallet_attestation_revoked_after_initial_verification(self):
        def revoke(**kw):self.wallet_keys.is_current.return_value=False;return True
        self.wallet_keys.verify_owner_and_approval.side_effect=revoke
        with self.assertRaises(CustodyDenied):self.wallet()
        self.assertIsNone(self.controller()._load(self.subject['account_ref']))
    def test_reorg_or_provider_loss_denies_read_and_signup_bridge(self):
        self.wallet();result=self.wallet('confirm');self.deployment.verify_public_deployment.return_value=False
        with self.assertRaises(CustodyDenied):self.wallet('read')
        self.assertFalse(self.controller().verified_for_registration(subject=self.subject,registration_ref='7'*64,
            commit_digest=result['commit_digest'],authorize=lambda:None))
    def test_confirmed_wallet_evidence_completes_protected_lifecycle(self):
        from imortal_custody.device_wallet_binding import RegistrationWalletBindingEvidence
        self.wallet();result=self.wallet('confirm')
        self.providers.bootstrap_wallet_verifier.other=RegistrationWalletBindingEvidence(bindings=self.controller())
        confirmed=self.lifecycle('confirm-wallet',4,{'wallet_binding_commit':result['commit_digest']})
        self.assertEqual(confirmed['status'],'wallet-confirmed');self.assertFalse(confirmed['can_transact'])
        self.assertEqual(self.wallet('read')['wallet_address'],result['wallet_address'])
    def test_pending_wallet_client_booleans_and_wrong_commit_cannot_complete_signup(self):
        from imortal_custody.device_wallet_binding import RegistrationWalletBindingEvidence
        pending=self.wallet()
        self.providers.bootstrap_wallet_verifier.other=RegistrationWalletBindingEvidence(bindings=self.controller())
        for evidence in ({'wallet_ready':True},{'wallet_binding_commit':pending['commit_digest']},{'wallet_binding_commit':'0'*64}):
            with self.assertRaises(CustodyDenied):self.lifecycle('confirm-wallet',4,evidence)
    def test_same_account_second_chain_keeps_owner_but_never_assumes_same_address(self):
        first=self.wallet();old_profile=self.profile
        self.profile={**self.profile,'chain_id':1}
        second=self.wallet()
        self.assertNotEqual(first['binding_ref'],second['binding_ref'])
        rows=self.wallet_journal._current()[2].values()
        self.assertEqual(len({row['binding']['salt'] for row in rows}),1)
        self.assertEqual(len({row['binding']['owner_fingerprint'] for row in rows}),1)
        self.assertTrue(all(row['wallet_address'] is None for row in rows))
    def test_stale_confirmation_commit_cannot_reassign_wallet(self):
        self.wallet();controller,args=self.wallet_request('confirm')
        self.wallet('confirm')
        with self.assertRaises(CustodyDenied):controller.apply(**args)

    def test_profile_change_during_native_attestation_denies(self):
        c,args=self.wallet_request()
        def change(**kw):c.profile={**c.profile,'factory_address':'0x'+'9'*40};return True
        self.wallet_keys.verify_owner_and_approval.side_effect=change
        with self.assertRaises(CustodyDenied):c.apply(**args)
        self.assertIsNone(self.controller()._load(self.subject['account_ref']))
    def test_reservation_fingerprint_claim_is_global_across_accounts(self):
        c,args=self.wallet_request();binding=copy.deepcopy(args['plan']['binding'])
        binding.update(account_ref='a'*64,device_ref='b'*64)
        competing={'request_id':c.slot(binding['account_ref'],binding['chain_id'],binding['network_set']),
            'state':'device-wallet-reserved','binding':binding,'wallet_address':None}
        self.wallet_journal._append(lambda _:competing)
        with self.assertRaises(CustodyDenied):c.apply(**args)
    def test_unique_wallet_address_checked_independently_of_key_claims(self):
        import hashlib
        self.wallet();c=self.controller();old=c._load(self.subject['account_ref'])
        competing=copy.deepcopy(old);other=competing['binding'];other.update(account_ref='a'*64,device_ref='b'*64)
        for role in ('owner','approval'):
            key=ec.generate_private_key(ec.SECP256R1());other[role+'_spki']=self.spki(key)
            other[role+'_fingerprint']=hashlib.sha256(base64.b64decode(other[role+'_spki'])).hexdigest()
        competing.update(request_id=c.slot(other['account_ref'],other['chain_id'],other['network_set']),
            state='device-wallet-confirmed',wallet_address='0x'+'4'*40,binding_ref=digest(other))
        self.wallet_journal._append(lambda _:competing)
        with self.assertRaises(CustodyDenied):self.wallet('confirm')
    def test_wallet_and_registration_clock_cannot_move_backwards(self):
        self.wallet();self.now-=1
        with self.assertRaises(CustodyDenied):self.wallet('read')

def load_tests(loader,tests,pattern):return unittest.TestSuite(Tests(name) for name in sorted(Tests.__dict__) if name.startswith('test_'))
if __name__=='__main__':unittest.main()
