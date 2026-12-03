"""Original hardware key remains present but loses account authority after recovery."""
import secrets
import unittest
from cryptography.hazmat.primitives.asymmetric import ec
from imortal_custody.common import CustodyDenied
from test_account_devices import AccountDevicesTests

class RevocationTests(AccountDevicesTests):
    def recover(self):
        self.apply();original_binding=self.session_binding()
        self.apply('link',2,self.extra);self.subject['device_ref']=self.extra
        linked_binding=self.session_binding();self.subject['device_ref']=self.replacement
        self.apply('request-recovery',3,self.replacement);self.now+=3600
        result=self.apply('complete-recovery',4,self.replacement)
        return result,original_binding,linked_binding

    def test_old_device_key_and_sessions_cannot_restore_account_after_recovery(self):
        result,original,linked=self.recover()
        self.assertIn(self.original,self.keys)  # Do not simulate wiping the stolen device.
        service=self.service()
        for binding in (original,linked):
            with self.assertRaises(CustodyDenied):service.verify_session_membership(binding=binding,registration_ref='7'*64,authorize=lambda:None)
        _,membership=service._load(self.subject['account_ref'])
        self.assertEqual({device for device,row in membership['devices'].items() if row['status']=='active'},
                         {self.replacement})
        for old_device in (self.original,self.extra):
            self.assertEqual(membership['devices'][old_device]['status'],'revoked')
        self.subject['device_ref']=self.original;self.assertIsNone(self.login_evidence())
        self.subject['device_ref']=self.replacement;self.assertIsNotNone(self.login_evidence())
        self.assertFalse(result['wallet_owner_changed']);self.assertFalse(result['can_transact'])
        self.assertEqual(self.registry._load(self.original)['status'],'active')  # Membership revocation is independently required.

    def test_revoked_original_cannot_link_fresh_device_but_new_owner_can(self):
        self.recover();fresh=secrets.token_hex(32);self.keys[fresh]=ec.generate_private_key(ec.SECP256R1());self.enroll(fresh)
        self.subject['device_ref']=self.original
        with self.assertRaises(CustodyDenied):self.apply('link',5,fresh)
        self.subject['device_ref']=self.replacement
        self.apply('link',5,fresh)
        self.subject['device_ref']=fresh;self.assertIsNotNone(self.login_evidence())
        self.subject['device_ref']=self.original;self.assertIsNone(self.login_evidence())

def load_tests(loader,tests,pattern):
    return unittest.TestSuite(RevocationTests(name) for name in sorted(RevocationTests.__dict__) if name.startswith('test_'))
