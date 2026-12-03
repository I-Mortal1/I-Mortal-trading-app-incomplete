import unittest
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.password_inputs import ProtectedPasswordInputs

class InputTests(unittest.TestCase):
    def setUp(self):
        self.now=1000;self.subject={k:v*64 for k,v in zip(('account_ref','device_ref','session_ref','grant_ref'),'cdef')}
        self.registry=ProtectedPasswordInputs(clock=lambda:self.now,maximum=4)
    def tearDown(self): self.registry.close()
    def stage(self):
        return self.registry.stage(subject=self.subject,action='verify',payload={'password':b'synthetic password'},authorize=lambda:None)
    def plan(self,reference):return dict(intent_ref=reference,subject_digest=digest(self.subject),account_ref=self.subject['account_ref'],action='verify')
    def test_one_use_and_subject_action_binding(self):
        ref=self.stage(); plan=self.plan(ref)
        with self.assertRaises(CustodyDenied):self.registry.consume(plan={**plan,'action':'create'},subject=self.subject,authorize=lambda:None)
        other={**self.subject,'device_ref':'1'*64}
        with self.assertRaises(CustodyDenied):self.registry.consume(plan=plan,subject=other,authorize=lambda:None)
        value=self.registry.consume(plan=plan,subject=self.subject,authorize=lambda:None)
        self.assertEqual(value['password'],bytearray(b'synthetic password'))
        value['password'][:]=b'\0'*len(value['password'])
        with self.assertRaises(CustodyDenied):self.registry.consume(plan=plan,subject=self.subject,authorize=lambda:None)
    def test_expiry_and_close_wipe_buffers(self):
        ref=self.stage();buffer=self.registry._entries[ref]['payload']['password'];self.now+=60
        with self.assertRaises(CustodyDenied):self.registry.consume(plan=self.plan(ref),subject=self.subject,authorize=lambda:None)
        self.assertFalse(any(buffer))
        ref=self.stage();buffer=self.registry._entries[ref]['payload']['password'];self.registry.close()
        self.assertFalse(any(buffer))
        with self.assertRaises(CustodyDenied):self.stage()
    def test_capacity_and_clock_rollback(self):
        for _ in range(4):self.stage()
        with self.assertRaises(CustodyDenied):self.stage()
        self.now-=1
        with self.assertRaises(CustodyDenied):self.stage()
    def test_authorization_revocation_burns_input_and_wipes(self):
        ref=self.stage();buffer=self.registry._entries[ref]['payload']['password'];calls=0
        def authorize():
            nonlocal calls
            calls+=1
            if calls==2:raise RuntimeError('revoked')
        with self.assertRaises(CustodyDenied):self.registry.consume(plan=self.plan(ref),subject=self.subject,authorize=authorize)
        self.assertNotIn(ref,self.registry._entries);self.assertFalse(any(buffer))

if __name__=='__main__':unittest.main()
