"""Actual local mTLS/root signatures; SNP hardware, peer service and anchors MOCKED."""
from copy import deepcopy
import hashlib
from pathlib import Path
import socket
import threading
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import serialization
import test_titan_authority as roots
import test_titan_enrollment as anchors
import test_mailbox_tls as tls
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.mailbox_plans import ProtectedMailboxOperatorPlans


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        roots.Tests.setUpClass();tls.Tests.setUpClass()

    def setUp(self):
        self.tls = tls.Tests('test_real_same_tls_connection_verifies_before_secret');self.tls.setUp()
        self.addCleanup(self.tls.doCleanups)
        self.case = roots.Tests('test_current_exact_enrollment');self.case.channel_key = self.tls.channel
        self.case.setUp();self.addCleanup(self.case.doCleanups);self.addCleanup(self.case.tearDown)
        self.args = self.case.prepare()
        self.journal = AuthorizationJournal(Path(self.case.tmp.name)/'operator-plans',stream='9'*64,anchor=anchors.Anchor(),bootstrap=True)
        self.addCleanup(self.journal.close)
        cert = x509.load_pem_x509_certificate(self.tls.pem).public_bytes(serialization.Encoding.DER)
        self.peer = hashlib.sha256(cert).hexdigest();self.peer_current = True;self.peer_action = None
        outer = self
        class Peers:
            def is_current(_, fingerprint, subject, now):
                if outer.peer_action is not None:outer.peer_action()
                return outer.peer_current and fingerprint == outer.peer and subject == outer.case.operator_subject
        self.peers = Peers();self.store = self.new_store()
        self.binding = {**self.store.binding,'nonce':'e'*64}

    def new_store(self, **changes):
        return ProtectedMailboxOperatorPlans(**{**dict(journal=self.journal,root_journal=self.case.journal,
            actors=self.case.actors,root_policy=self.case.gate.policy,origin='https://operator.example.invalid',
            workload_digest=self.case.verifier.image,release_digest='7'*64,channel_spki_digest=self.case.verifier.channel,
            peer_authority=self.peers,clock=lambda:self.case.now),**changes})

    def publish(self, **changes):
        args = {k:deepcopy(v) if k != 'authority' else v for k,v in self.args.items() if k not in ('admission','actors','actor_policy')}
        return self.store.publish(**{**args,'peer_certificate_sha256':self.peer,**changes})

    def connection(self):
        server,client = socket.socketpair();server.settimeout(3);client.settimeout(3)
        hold = threading.Event();errors = []
        def run():
            try:
                with self.tls.context.wrap_socket(client,server_hostname='operator.example.invalid'):
                    hold.wait(10)
            except Exception as exc:errors.append(type(exc).__name__)
        thread = threading.Thread(target=run,daemon=True);thread.start()
        conn = self.tls.server_context.wrap_socket(server,server_side=True)
        def finish():conn.close();hold.set();thread.join(3)
        self.addCleanup(finish)
        return conn

    def claim(self, **changes):
        return self.store.claim(**{**dict(connection=self.connection(),binding=self.binding,
            authority=self.case.make_gate(),admission=self.case.mail_admission),**changes})

    def test_signed_preapproved_plan_claims_once_on_actual_mtls(self):
        result = self.publish();self.assertEqual(result['intent_ref'],self.args['plan']['intent_ref'])
        root = self.claim();self.addCleanup(root.abort)
        self.assertEqual(root._plan,self.args['plan'])
        self.assertEqual(self.case.journal.current(self.args['challenge']['request_id'])['state'],'signing')
        with self.assertRaises(CustodyDenied):self.claim()

    def test_client_binding_cannot_choose_scope_or_intent(self):
        self.publish()
        for key,value in (('origin','https://wrong.invalid'),('workload_digest','1'*64),('intent_ref','1'*64)):
            with self.subTest(key=key),self.assertRaises(CustodyDenied):self.claim(binding={**self.binding,key:value})
        self.assertEqual(self.journal.current(self.args['challenge']['request_id'])['state'],'operator-mail-plan-pending')

    def test_missing_plan_denied(self):
        with self.assertRaises(CustodyDenied):self.claim()

    def test_unsigned_plan_never_persisted(self):
        bad = deepcopy(self.args['root_receipt']);bad['signature'] = 'AA'
        with self.assertRaises(CustodyDenied):self.publish(root_receipt=bad)
        self.assertFalse(self.journal._current()[2])

    def test_unapproved_peer_never_persisted(self):
        self.peer_current = False
        with self.assertRaises(CustodyDenied):self.publish()
        self.assertFalse(self.journal._current()[2])

    def test_revoked_peer_cannot_claim(self):
        self.publish();self.peer_current = False
        with self.assertRaises(CustodyDenied):self.claim()
        self.assertEqual(self.case.journal.current(self.args['challenge']['request_id'])['state'],'issued')

    def test_revoked_root_cannot_claim(self):
        self.publish();self.case.current = False
        with self.assertRaises(CustodyDenied):self.claim()

    def test_expired_plan_cannot_claim(self):
        self.publish();self.case.now += 120
        with self.assertRaises(CustodyDenied):self.claim()

    def test_no_second_pending_plan_for_same_peer(self):
        self.publish();self.args = self.case.prepare()
        with self.assertRaises(CustodyDenied):self.publish()
        self.assertEqual(len(self.journal._current()[2]),1)

    def test_claim_failure_is_durably_burned(self):
        self.publish()
        with patch('imortal_custody.mailbox_plans.ProtectedTitanRootAuthorization',side_effect=ValueError()):
            with self.assertRaises(CustodyDenied):self.claim()
        self.store = self.new_store()
        with self.assertRaises(CustodyDenied):self.claim()
        self.assertEqual(self.journal.current(self.args['challenge']['request_id'])['state'],'operator-mail-plan-claimed')

    def test_anchor_outage_denies_claim(self):
        self.publish()
        with patch.object(self.journal.anchor,'read',side_effect=RuntimeError()):
            with self.assertRaises(CustodyDenied):self.claim()

    def test_foreign_journal_stream_denied(self):
        self.journal._append(lambda _:dict(request_id='1'*64,state='foreign'))
        with self.assertRaises(CustodyDenied):self.publish()

    def test_profile_mutation_denied(self):
        self.store.binding['release_digest'] = '1'*64
        with self.assertRaises(CustodyDenied):self.publish()

    def test_root_and_plan_journals_cannot_alias(self):
        with self.assertRaises(CustodyDenied):self.new_store(journal=self.case.journal)

    def test_publication_does_not_consume_root(self):
        self.publish()
        self.assertEqual(self.case.journal.current(self.args['challenge']['request_id'])['state'],'issued')

    def test_expiry_during_peer_check_denies_publication(self):
        self.peer_action = lambda:setattr(self.case,'now',1120)
        with self.assertRaises(CustodyDenied):self.publish()
        self.assertFalse(self.journal._current()[2])

    def test_wrong_thread_denied_before_journal_or_root(self):
        results = []
        def run():
            try:self.publish()
            except CustodyDenied:results.append('denied')
        thread = threading.Thread(target=run);thread.start();thread.join(3)
        self.assertEqual(results,['denied']);self.assertFalse(self.journal._current()[2])

    def test_pending_plan_survives_new_resolver_instance(self):
        self.publish();self.store = self.new_store()
        root = self.claim();self.addCleanup(root.abort)
        self.assertEqual(root._plan,self.args['plan'])

    def test_clock_rollback_after_reconstruction_denied(self):
        self.publish();self.case.now -= 1;self.store = self.new_store()
        with self.assertRaises(CustodyDenied):self.claim()

    def test_root_scope_substitution_denied(self):
        plan = deepcopy(self.args['plan']);plan['request']['credential_ref'] = '1'*64
        with self.assertRaises(CustodyDenied):self.publish(plan=plan)
        self.assertFalse(self.journal._current()[2])

    def test_non_enrollment_plan_denied(self):
        for action in ('release','revoke'):
            self.args = self.case.prepare(action)
            with self.assertRaises(CustodyDenied):self.publish()
        self.assertFalse(self.journal._current()[2])

    def test_reconciliation_plan_denied(self):
        self.args = self.case.prepare(admission_digest='1'*64)
        with self.assertRaises(CustodyDenied):self.publish()

    def test_consumed_root_cannot_be_published(self):
        from imortal_custody.titan_authority import ProtectedTitanRootAuthorization
        root = ProtectedTitanRootAuthorization(**self.args);self.addCleanup(root.abort)
        with self.assertRaises(CustodyDenied):self.publish(authority=self.case.make_gate())

    def test_uncertain_anchor_commit_cannot_be_replayed(self):
        self.publish()
        with patch.object(self.journal.anchor,'compare_and_swap',return_value=False):
            with self.assertRaises(CustodyDenied):self.claim()
        with self.assertRaises(CustodyDenied):self.claim()
        self.assertEqual(self.case.journal.current(self.args['challenge']['request_id'])['state'],'issued')

    def test_ambiguous_pending_records_denied(self):
        self.publish();first = self.journal.current(self.args['challenge']['request_id'])
        self.args = self.case.prepare()
        second = {**first,'request_id':self.args['challenge']['request_id'],
            'plan':deepcopy(self.args['plan']),'challenge':deepcopy(self.args['challenge']),
            'root_receipt':deepcopy(self.args['root_receipt'])}
        # Simulates inconsistent durable administration; normal publish forbids this.
        self.journal._append(lambda _:second)
        with self.assertRaises(CustodyDenied):self.claim()

    def test_fake_connection_and_missing_nonce_denied(self):
        self.publish()
        with self.assertRaises(CustodyDenied):self.claim(connection=object())
        with self.assertRaises(CustodyDenied):self.claim(binding=self.store.binding)

    def test_mutating_published_caller_input_does_not_change_stored_plan(self):
        self.publish();self.args['plan']['intent_ref'] = '1'*64
        root = self.claim();self.addCleanup(root.abort)
        self.assertNotEqual(root._plan['intent_ref'],self.args['plan']['intent_ref'])


if __name__ == '__main__':unittest.main()
