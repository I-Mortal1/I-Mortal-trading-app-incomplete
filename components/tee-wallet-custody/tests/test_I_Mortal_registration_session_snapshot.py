"""I_Mortal key-free registration/session public boundary checks."""
import unittest
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.registration_lifecycle import RegistrationLifecycle as Lifecycle
from imortal_custody.initial_session import ProtectedInitialSession as Session

class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class Poison:
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError()
            def __hash__(self):seen.append('hash');raise AssertionError()
            def __getattr__(self,name):seen.append(name);raise AssertionError()
        self.poison=Poison()
    def test_lifecycle_plan_rejects_active_action(self):
        with self.assertRaises(CustodyDenied):Lifecycle.describe(subject={},registration_ref='a'*64,action=self.poison,revision=1,evidence_digest='b'*64,intent_ref='c'*64)
        self.assertEqual(self.touched,[])
    def test_lifecycle_apply_denies_before_provider(self):
        with self.assertRaisesRegex(CustodyDenied,'REGISTRATION_ROOT_SCOPE_REQUIRED'):
            Lifecycle.apply(self.poison,plan=self.poison,challenge={},root_receipt={},evidence={})
        self.assertEqual(self.touched,[])
    def test_session_constructor_rejects_active_subject_before_services(self):
        with self.assertRaises(CustodyDenied):Session(subject=self.poison,registration_ref='a'*64,password=self.poison,members=self.poison,email=self.poison,lifecycle=self.poison,sessions=self.poison,policy=self.poison,mfa=self.poison,clock=self.poison)
        self.assertEqual(self.touched,[])
    def session(self):
        s=object.__new__(Session);s._phase='new';s._token=None;return s
    def test_admission_rejects_active_signature_without_copy(self):
        s=self.session()
        with self.assertRaisesRegex(CustodyDenied,'INITIAL_SESSION_ADMISSION_DENIED'):
            s.admit(password_request={},device_request={'plan':{},'challenge':{},'root_receipt':{},'signature':self.poison})
        self.assertEqual(s._phase,'closed');self.assertEqual(self.touched,[])
    def test_admission_rejects_active_metadata_without_copy(self):
        s=self.session()
        with self.assertRaises(CustodyDenied):s.admit(password_request=self.poison,device_request={'plan':{},'challenge':{},'root_receipt':{},'signature':b''})
        self.assertEqual(self.touched,[])
    def test_retired_login_rejects_plain_factors_before_password(self):
        s = self.session()
        s.registration = 'a'*64
        s.subject = {'account_ref': 'b'*64}
        s.password = self.poison
        challenge = {'scope': {'subject': s.subject}}
        password = {'plan': {'action': 'verify'}, 'challenge': challenge, 'root_receipt': {}}
        device = {'plan': {'registration_ref': s.registration}, 'challenge': challenge,
                  'root_receipt': {}, 'signature': b''}
        with self.assertRaisesRegex(CustodyDenied, '^INITIAL_SESSION_ADMISSION_DENIED$'):
            s.admit(password_request=password, device_request=device)
        self.assertEqual(s._phase, 'closed')
        self.assertEqual(self.touched, [])
        with self.assertRaisesRegex(CustodyDenied, '^INITIAL_SESSION_ATTEMPT_ALREADY_USED$'):
            s.admit(password_request=password, device_request=device)
    def test_persistence_rejects_active_metadata_before_state(self):
        s=self.session()
        with self.assertRaises(CustodyDenied):s.persist(intent_ref='a'*64,challenge=self.poison,root_receipt={})
        self.assertEqual(self.touched,[])
    def test_plain_lifecycle_read_plan_is_preserved(self):
        subject={k:v*64 for k,v in zip(('account_ref','device_ref','session_ref','grant_ref'),'abcd')}
        p=Lifecycle.describe(subject=subject,registration_ref='e'*64,action='read',revision=1,evidence_digest=digest({}),intent_ref='f'*64)
        self.assertEqual(p['subject_digest'],digest(subject));self.assertEqual(p['action'],'read')
if __name__=='__main__':unittest.main()
