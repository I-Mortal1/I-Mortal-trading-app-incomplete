"""Synthetic factory safety; real local TLS, MOCKED SNP/anchors/peer services."""
import threading
import unittest
from unittest.mock import Mock,patch
import test_mailbox_plans as fixture
import test_titan_enrollment as anchors
from pathlib import Path
from imortal_custody.common import CustodyDenied
from imortal_custody.google_snp_channel import GoogleSnpChannelVerifier
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.mailbox_factory import ProtectedMailboxRequestFactory
from imortal_custody.mailbox_listener import ProtectedMailboxListenerRequest
from imortal_custody.titan_email import TitanMailRoute,NO_REPLY
from imortal_custody.titan_inputs import ProtectedTitanMailboxInputs


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.Tests.setUpClass()

    def setUp(self):
        self.fixture = fixture.Tests('test_signed_preapproved_plan_claims_once_on_actual_mtls')
        self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.case = self.fixture.case
        self.quota = AuthorizationJournal(Path(self.case.tmp.name)/'factory-quota',stream='3'*64,anchor=anchors.Anchor(),bootstrap=True)
        self.addCleanup(self.quota.close)
        self.inputs = ProtectedTitanMailboxInputs(clock=lambda:self.case.now);self.addCleanup(self.inputs.close)
        self.egress = Mock();self.egress.authorize_mail.return_value = True
        self.adapter = GoogleSnpChannelVerifier(verifier=self.case.verifier,
            release_authority=self.fixture.tls.authority,origin=self.fixture.store.binding['origin'],release_digest='7'*64)
        self.options = dict(context=self.fixture.tls.server_context,plans=self.fixture.store,authority=self.case.make_gate(),
            admission=self.case.mail_admission,inputs=self.inputs,channel_adapter=self.adapter,
            route=TitanMailRoute(NO_REPLY,'8.8.8.8','e'*64,'f'*64,'a'*64),quota_journal=self.quota,
            private_egress=self.egress,clock=lambda:self.case.now,daily_application_budget=1,max_parallel_sends=1)

    def factory(self, **changes):
        factory = ProtectedMailboxRequestFactory(**{**self.options,**changes});self.addCleanup(factory.close)
        return factory

    def open(self, factory, **changes):
        return factory(**{**dict(connection=self.fixture.connection(),peer_certificate_sha256=self.fixture.peer,binding=self.fixture.binding),**changes})

    def root_state(self):return self.case.journal.current(self.fixture.args['challenge']['request_id'])['state']

    def test_typed_request_and_cleanup_without_secret_or_smtp(self):
        self.fixture.publish();factory = self.factory()
        with patch('imortal_custody.titan_email._PinnedSmtp') as smtp:
            with self.open(factory) as request:
                self.assertIs(type(request),ProtectedMailboxListenerRequest)
                self.assertEqual(self.root_state(),'signing')
            smtp.assert_not_called()
        self.assertEqual(self.root_state(),'uncertain');self.assertFalse(self.inputs._entries)
        self.assertIsNone(factory._active);self.assertIsNotNone(self.quota.db)

    def test_assembly_failure_after_claim_aborts_root(self):
        self.fixture.publish();factory = self.factory()
        with patch('imortal_custody.mailbox_factory.ProtectedTitanMailComposition',side_effect=ValueError()):
            with self.assertRaises(CustodyDenied):
                with self.open(factory):self.fail('not assembled')
        self.assertEqual(self.root_state(),'uncertain');self.assertIsNone(factory._active)

    def test_active_binding_copy_hook_denies_before_root_claim(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return 'bad'
        self.fixture.publish();factory=self.factory()
        with self.assertRaises(CustodyDenied):
            with self.open(factory,binding={'origin':Poison()}):self.fail('not assembled')
        self.assertEqual(touched,[]);self.assertEqual(self.root_state(),'issued')

    def test_request_constructor_failure_closes_receiver(self):
        self.fixture.publish();factory = self.factory()
        with patch('imortal_custody.mailbox_factory.ProtectedMailboxListenerRequest',side_effect=ValueError()):
            with self.assertRaises(CustodyDenied):
                with self.open(factory):self.fail('not assembled')
        self.assertEqual(self.root_state(),'uncertain');self.assertFalse(self.inputs._entries)

    def test_body_exception_aborts_and_is_redacted(self):
        self.fixture.publish();factory = self.factory()
        with self.assertRaises(CustodyDenied) as error:
            with self.open(factory):raise ValueError('synthetic sensitive diagnostic')
        self.assertNotIn('sensitive',str(error.exception));self.assertEqual(self.root_state(),'uncertain')

    def test_reentrant_attempt_does_not_close_active_root(self):
        self.fixture.publish();factory = self.factory()
        with self.open(factory):
            with self.assertRaises(CustodyDenied):
                with self.open(factory):self.fail('reentered')
            self.assertEqual(self.root_state(),'signing');self.assertIsNotNone(factory._active)
        self.assertEqual(self.root_state(),'uncertain')

    def test_forged_fingerprint_denied_before_claim(self):
        self.fixture.publish();factory = self.factory()
        with self.assertRaises(CustodyDenied):
            with self.open(factory,peer_certificate_sha256='1'*64):self.fail('forged peer')
        self.assertEqual(self.root_state(),'issued')
        self.assertEqual(self.fixture.journal.current(self.fixture.args['challenge']['request_id'])['state'],'operator-mail-plan-pending')

    def test_binding_substitution_denied_before_claim(self):
        self.fixture.publish();factory = self.factory()
        with self.assertRaises(CustodyDenied):
            with self.open(factory,binding={**self.fixture.binding,'release_digest':'1'*64}):self.fail('wrong binding')
        self.assertEqual(self.root_state(),'issued')

    def test_missing_pending_plan_denied(self):
        factory = self.factory()
        with self.assertRaises(CustodyDenied):
            with self.open(factory):self.fail('no pending plan')
        self.assertEqual(self.root_state(),'issued')

    def test_wrong_credential_route_aborts_after_claim(self):
        self.fixture.publish();factory = self.factory(route=TitanMailRoute(NO_REPLY,'8.8.8.8','e'*64,'f'*64,'1'*64))
        with self.assertRaises(CustodyDenied):
            with self.open(factory):self.fail('wrong route')
        self.assertEqual(self.root_state(),'uncertain')

    def test_six_journals_must_be_distinct(self):
        for journal in (self.fixture.journal,self.case.journal,self.case.mail_records.journal,self.case.mail_registry,self.case.mail_admission.journal):
            with self.subTest(stream=journal.stream),self.assertRaises(CustodyDenied):self.factory(quota_journal=journal)

    def test_approving_objects_and_invalid_limits_denied(self):
        for field,value in (('plans',Mock()),('authority',Mock()),('admission',Mock()),('inputs',Mock()),
                            ('daily_application_budget',True),('daily_application_budget',501),('max_parallel_sends',5)):
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.factory(**{field:value})

    def test_dependency_rebinding_denied_before_claim(self):
        self.fixture.publish();factory = self.factory();factory.egress = Mock()
        with self.assertRaises(CustodyDenied):
            with self.open(factory):self.fail('rebound dependency')
        self.assertEqual(self.root_state(),'issued')

    def test_closed_input_store_denied_before_claim(self):
        self.fixture.publish();factory = self.factory();self.inputs.close()
        with self.assertRaises(CustodyDenied):
            with self.open(factory):self.fail('closed input store')
        self.assertEqual(self.root_state(),'issued')

    def test_wrong_thread_exit_preserves_owner_cleanup(self):
        self.fixture.publish();factory = self.factory();context = self.open(factory);context.__enter__()
        results = []
        def run():
            try:context.__exit__(None,None,None)
            except CustodyDenied:results.append('denied')
        thread = threading.Thread(target=run);thread.start();thread.join(3)
        self.assertEqual(results,['denied']);self.assertEqual(self.root_state(),'signing')
        self.assertIsNotNone(factory._active)
        factory.close();self.assertEqual(self.root_state(),'uncertain')

    def test_pending_input_wiped_on_caller_failure(self):
        self.fixture.publish();factory = self.factory();buffer = None
        with self.assertRaises(CustodyDenied):
            with self.open(factory) as request:
                ref = self.inputs.stage(authority=request.receiver.authority,password=bytearray(b'synthetic only'))
                request.receiver._reference = ref;buffer = self.inputs._entries[ref]['password']
                raise ValueError('synthetic caller interruption')
        self.assertFalse(self.inputs._entries);self.assertFalse(any(buffer));self.assertEqual(self.root_state(),'uncertain')

    def test_changed_budget_denied_before_claim(self):
        self.fixture.publish();factory = self.factory();factory.budget = 500
        with self.assertRaises(CustodyDenied):
            with self.open(factory):self.fail('changed budget')
        self.assertEqual(self.root_state(),'issued')

    def test_revoked_peer_denies_assembly(self):
        self.fixture.publish();factory = self.factory();self.fixture.peer_current = False
        with self.assertRaises(CustodyDenied):
            with self.open(factory):self.fail('revoked peer')
        self.assertEqual(self.root_state(),'issued')


if __name__=='__main__':unittest.main()
