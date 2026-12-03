"""I_Mortal slot conservation under injected public-data lifecycle failures."""
import threading
import unittest
from unittest.mock import patch
import imortal_custody.mtls as module
import test_I_Mortal_checkpoint_listener as fixture


class Tests(unittest.TestCase):
    def worker(self):
        case=fixture.Tests('test_normal_handler_and_owned_tls_retire')
        case.setUp();self.addCleanup(case.doCleanups)
        owner,raw,secured=case.server()
        original=owner.slots
        releases=[]
        class Counted:
            def acquire(self,**kwargs):return original.acquire(**kwargs)
            def release(self):
                releases.append(True)
                return original.release()
        owner.slots=Counted()
        return case,owner,raw,secured,releases

    def assert_retired(self,owner,releases):
        self.assertEqual(len(releases),1)
        self.assertFalse(hasattr(owner._fixture_scope,'current'))
        self.assertTrue(owner.slots.acquire(blocking=False))
        self.assertFalse(owner.slots.acquire(blocking=False))
        owner.slots.release()

    def test_timer_construction_failure_releases_once(self):
        _,owner,raw,_,releases=self.worker();owner.slots.acquire()
        with patch.object(module.threading,'Timer',side_effect=MemoryError('public fixture')):
            owner.process_request_thread(raw,('fixture',1))
        self.assertTrue(raw.closed);self.assertEqual(owner.events,[])
        self.assert_retired(owner,releases)

    def test_timer_start_failure_releases_once(self):
        _,owner,raw,_,releases=self.worker();owner.slots.acquire()
        with patch.object(fixture.Timer,'start',side_effect=RuntimeError('public fixture')):
            owner.process_request_thread(raw,('fixture',1))
        self.assertTrue(raw.closed);self.assertTrue(fixture.Timer.created[-1].cancelled)
        self.assert_retired(owner,releases)

    def test_timer_cancel_failure_still_releases_once(self):
        _,owner,raw,secured,releases=self.worker();owner.slots.acquire()
        with patch.object(fixture.Timer,'cancel',side_effect=RuntimeError('public fixture')):
            owner.process_request_thread(raw,('fixture',1))
        self.assertTrue(secured.closed);self.assert_retired(owner,releases)

    def test_late_callback_does_not_release_another_slot(self):
        _,owner,raw,_,releases=self.worker();owner.slots.acquire()
        owner.process_request_thread(raw,('fixture',1))
        self.assertTrue(owner.slots.acquire(blocking=False))
        fixture.Timer.created[-1].callback()
        self.assertEqual(len(releases),1)
        self.assertFalse(owner.slots.acquire(blocking=False))
        self.assertFalse(hasattr(owner._fixture_scope,'current'))
        owner.slots.release()

    def test_dispatch_base_exception_releases_once_and_propagates(self):
        _,owner,raw,_,releases=self.worker()
        with patch.object(fixture.Base,'process_request',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):owner.process_request(raw,('fixture',1))
        self.assertTrue(raw.closed);self.assert_retired(owner,releases)

    def test_handler_base_exception_releases_once_and_propagates(self):
        _,owner,raw,secured,releases=self.worker();owner.slots.acquire()
        with patch.object(owner,'finish_request',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):owner.process_request_thread(raw,('fixture',1))
        self.assertTrue(secured.closed);self.assert_retired(owner,releases)

    def test_pool_rejections_do_not_create_slots(self):
        _,owner,raw,_,releases=self.worker();owner.slots.acquire()
        for _ in range(3):owner.process_request(raw,('fixture',1))
        self.assertEqual(releases,[])
        self.assertFalse(owner.slots.acquire(blocking=False));owner.slots.release()

    def test_scope_not_reused_after_failed_request(self):
        _,owner,raw,_,releases=self.worker();owner.slots.acquire()
        with patch.object(module.threading,'Event',side_effect=MemoryError('public fixture')):
            owner.process_request_thread(raw,('fixture',1))
        self.assert_retired(owner,releases)
        with self.assertRaises(module.CustodyDenied):owner._check_request_budget()


if __name__=='__main__':unittest.main()
