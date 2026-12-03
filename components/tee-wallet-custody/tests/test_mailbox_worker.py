"""Existing private SQLite files with MOCKED independent anchors; no bootstrap."""
from pathlib import Path
import os
import tempfile
import threading
import unittest
from unittest.mock import Mock,patch
import test_titan_enrollment as fixture
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.mailbox_worker import ProtectedMailboxWorkerJournals,ROLES


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.paths = {role:self.root/role for role in ROLES}
        self.streams = {role:str(index+1)*64 for index,role in enumerate(ROLES)}
        self.anchors = {role:fixture.Anchor() for role in ROLES}
        for role in ROLES:
            journal = AuthorizationJournal(self.paths[role],stream=self.streams[role],anchor=self.anchors[role],bootstrap=True)
            journal.close()  # Test-fixture preparation only; worker never bootstraps.

    def worker(self, **changes):
        worker = ProtectedMailboxWorkerJournals(**{**dict(paths=self.paths,streams=self.streams,anchors=self.anchors),**changes})
        self.addCleanup(worker.close)
        return worker

    def test_opens_existing_and_closes_every_connection(self):
        worker = self.worker()
        with worker:
            journals = worker.journals
            self.assertEqual(set(journals),set(ROLES))
            with self.assertRaises(TypeError):journals['other'] = None
        self.assertTrue(all(j.db is None for j in journals.values()))

    def test_missing_file_never_created(self):
        self.paths['quota'].unlink()
        with self.assertRaises(CustodyDenied):self.worker()
        self.assertFalse(self.paths['quota'].exists())

    def test_missing_schema_denied_without_bootstrap(self):
        self.paths['admission'].write_bytes(b'')
        worker = self.worker()
        with self.assertRaises(CustodyDenied):worker.__enter__()
        import sqlite3
        db = sqlite3.connect(self.paths['admission']);self.addCleanup(db.close)
        self.assertEqual(db.execute("select name from sqlite_master where name='events'").fetchall(),[])

    def test_duplicate_paths_or_streams_denied(self):
        with self.assertRaises(CustodyDenied):self.worker(paths={**self.paths,'quota':self.paths['root']})
        with self.assertRaises(CustodyDenied):self.worker(streams={**self.streams,'quota':self.streams['root']})

    def test_public_permissions_denied(self):
        self.paths['data'].chmod(0o644)
        with self.assertRaises(CustodyDenied):self.worker()

    def test_symlink_denied(self):
        self.paths['data'].unlink();self.paths['data'].symlink_to(self.paths['root'])
        with self.assertRaises(CustodyDenied):self.worker()

    def test_hardlink_denied(self):
        self.paths['data'].unlink();os.link(self.paths['root'],self.paths['data'])
        with self.assertRaises(CustodyDenied):self.worker()

    def test_anchor_outage_closes_already_open_journals(self):
        worker = self.worker();opened = []
        def create(*args,**kwargs):
            journal = AuthorizationJournal(*args,**kwargs);opened.append(journal);return journal
        with patch.object(self.anchors['admission'],'read',side_effect=RuntimeError('synthetic outage')):
            # Construct after method change so failure is an anchor read, not rebinding.
            worker = self.worker()
            with patch('imortal_custody.mailbox_worker.AuthorizationJournal',side_effect=create):
                with self.assertRaises(CustodyDenied):worker.__enter__()
        self.assertGreater(len(opened),0);self.assertTrue(all(j.db is None for j in opened))

    def test_changed_anchor_method_denied(self):
        worker = self.worker()
        with patch.object(self.anchors['root'],'read',return_value=True):
            with self.assertRaises(CustodyDenied):worker.__enter__()

    def test_rollback_mismatch_denied(self):
        worker = self.worker();self.anchors['quota'].head={'sequence':1,'head':'1'*64}
        with self.assertRaises(CustodyDenied):worker.__enter__()

    def test_file_replacement_denied(self):
        worker = self.worker();replacement = self.root/'replacement'
        replacement.write_bytes(self.paths['data'].read_bytes());replacement.chmod(0o600)
        os.replace(replacement,self.paths['data'])
        with self.assertRaises(CustodyDenied):worker.__enter__()

    def test_reentrant_open_preserves_active_journals(self):
        worker = self.worker()
        with worker:
            journals = worker.journals
            with self.assertRaises(CustodyDenied):worker.__enter__()
            self.assertTrue(all(j.db is not None for j in journals.values()))

    def test_foreign_thread_cannot_close_owner_journals(self):
        worker = self.worker();worker.__enter__();journals = worker.journals;result = []
        def close():
            try:worker.close()
            except CustodyDenied:result.append('denied')
        thread = threading.Thread(target=close);thread.start();thread.join(3)
        self.assertEqual(result,['denied']);self.assertTrue(all(j.db is not None for j in journals.values()))
        worker.close();self.assertTrue(all(j.db is None for j in journals.values()))

    def test_close_before_open_is_terminal(self):
        worker = self.worker();worker.close()
        with self.assertRaises(CustodyDenied):worker.__enter__()

    def test_cleanup_attempts_every_journal_after_failure(self):
        worker = self.worker();worker.__enter__();journals = worker.journals
        original = journals['quota'].close
        def failed():original();raise RuntimeError('synthetic close failure')
        with patch.object(journals['quota'],'close',side_effect=failed):
            with self.assertRaises(CustodyDenied):worker.close()
        self.assertTrue(all(j.db is None for j in journals.values()))

    def test_factory_cleanup_failure_still_closes_journals(self):
        worker = self.worker();worker.__enter__();journals = worker.journals
        worker._factory = Mock();worker._factory.close.side_effect = RuntimeError('synthetic cleanup failure')
        with self.assertRaises(CustodyDenied):worker.close()
        self.assertTrue(all(j.db is None for j in journals.values()))

    def test_interrupted_open_closes_previously_opened_journals(self):
        worker = self.worker();opened = []
        def create(*args,**kwargs):
            if len(opened)==2:raise KeyboardInterrupt()
            journal = AuthorizationJournal(*args,**kwargs);opened.append(journal);return journal
        with patch('imortal_custody.mailbox_worker.AuthorizationJournal',side_effect=create):
            with self.assertRaises(KeyboardInterrupt):worker.__enter__()
        self.assertEqual(len(opened),2);self.assertTrue(all(j.db is None for j in opened))

    def test_interrupted_factory_cleanup_still_closes_all_journals(self):
        worker = self.worker();worker.__enter__();journals = worker.journals
        worker._factory = Mock();worker._factory.close.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):worker.close()
        self.assertTrue(all(j.db is None for j in journals.values()))

    def test_interrupted_journal_cleanup_still_attempts_remaining_roles(self):
        worker = self.worker();worker.__enter__();journals = worker.journals
        original = journals['quota'].close
        def interrupt():original();raise KeyboardInterrupt()
        with patch.object(journals['quota'],'close',side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):worker.close()
        self.assertTrue(all(j.db is None for j in journals.values()))

    def test_journal_access_before_open_or_after_close_denied(self):
        worker = self.worker()
        with self.assertRaises(CustodyDenied):_ = worker.journals
        with worker:self.assertEqual(len(worker.journals),6)
        with self.assertRaises(CustodyDenied):_ = worker.journals

    def test_untyped_factory_does_not_take_ownership(self):
        worker = self.worker()
        with worker:
            with self.assertRaises(CustodyDenied):
                with worker.request(factory=object(),connection=None,peer_certificate_sha256='1'*64,binding={}):pass
            self.assertEqual(len(worker.journals),6)


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_mailbox_factory as factory_fixture
        factory_fixture.Tests.setUpClass()

    def test_factory_uses_reopened_worker_journals_and_closes_first(self):
        import test_mailbox_factory as factory_fixture
        from imortal_custody.mailbox_factory import ProtectedMailboxRequestFactory
        from imortal_custody.mailbox_plans import ProtectedMailboxOperatorPlans
        from imortal_custody.titan_admission import ProtectedTitanMailboxAdmission
        case = factory_fixture.Tests('test_typed_request_and_cleanup_without_secret_or_smtp')
        case.setUp();self.addCleanup(case.doCleanups)
        fixture = case.fixture;fixture.publish()
        original = dict(plans=fixture.journal,root=case.case.journal,data=case.case.mail_records.journal,
            registry=case.case.mail_registry,admission=case.case.mail_admission.journal,quota=case.quota)
        worker = ProtectedMailboxWorkerJournals(paths={k:v.path for k,v in original.items()},
            streams={k:v.stream for k,v in original.items()},anchors={k:v.anchor for k,v in original.items()})
        self.addCleanup(worker.close)
        for journal in original.values():journal.close()
        with worker:
            journals = worker.journals
            case.case.journal = case.case.authority.journal = journals['root']
            case.case.mail_records.journal = journals['data']
            admission = ProtectedTitanMailboxAdmission(records=case.case.mail_records,registry_journal=journals['registry'],
                journal=journals['admission'],root_journal=journals['root'])
            plans = ProtectedMailboxOperatorPlans(journal=journals['plans'],root_journal=journals['root'],
                actors=case.case.actors,root_policy=fixture.store.policy,origin=fixture.store.binding['origin'],
                workload_digest=case.case.verifier.image,release_digest='7'*64,channel_spki_digest=case.case.verifier.channel,
                peer_authority=fixture.peers,clock=lambda:case.case.now)
            factory = ProtectedMailboxRequestFactory(**{**case.options,'plans':plans,'admission':admission,
                'authority':case.case.make_gate(),'quota_journal':journals['quota']})
            self.addCleanup(factory.close)
            with worker.request(factory=factory,connection=fixture.connection(),peer_certificate_sha256=fixture.peer,
                                binding=fixture.binding) as request:
                self.assertIs(request.receiver.authority._authority.journal,journals['root'])
                self.assertEqual(case.root_state(),'signing')
            self.assertIsNone(factory._active)
            self.assertEqual(case.root_state(),'uncertain')
            with self.assertRaises(CustodyDenied):
                with worker.request(factory=factory,connection=None,peer_certificate_sha256=fixture.peer,binding=fixture.binding):pass
            self.assertTrue(all(j.db is not None for j in journals.values()))
            # A host shutdown must abort the active root while SQL is still open.
            second = ProtectedMailboxRequestFactory(**{**case.options,'plans':plans,'admission':admission,
                'authority':case.case.make_gate(),'quota_journal':journals['quota']})
            self.addCleanup(second.close)
            order = []
            worker._factory = second
            original_close = second.close
            def close_factory():
                self.assertTrue(all(j.db is not None for j in journals.values()))
                order.append('factory');original_close()
            with patch.object(second,'close',side_effect=close_factory):worker.close()
            self.assertEqual(order,['factory'])
        self.assertTrue(all(j.db is None for j in journals.values()))


if __name__=='__main__':unittest.main()
