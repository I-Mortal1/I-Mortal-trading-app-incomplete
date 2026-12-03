"""I_Mortal key-free metadata binding tests; no authority is established."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.authentication_key_record import bind_authentication_key_record as bind

def record(platform='windows'):
    r={k:format(i,'064x') for i,k in enumerate(('account_ref','device_ref','registration_ref','key_fingerprint','original_anchor_fingerprint','immutable_key_version_ref','provenance_digest','policy_digest','enrollment_operation_ref'),1)}
    return dict(r,protocol='imortal-authentication-key-record-v1',role='account_authentication',platform=platform,other_role_fingerprints=['a'*64],authority_epoch=1)

class Tests(unittest.TestCase):
    def test_exact_bindings_for_all_five_platforms(self):
        for platform in ('windows','linux','android','ios','macos'):
            r=record(platform);out=bind(r,expected_record=record(platform));r['other_role_fingerprints'].append('b'*64)
            self.assertEqual(out,record(platform))
    def test_cross_account_device_and_registration_rejected(self):
        for field in ('account_ref','device_ref','registration_ref'):
            with self.subTest(field=field):
                r=record();r[field]='f'*64
                with self.assertRaises(CustodyDenied):bind(r,expected_record=record())
    def test_key_version_and_key_fingerprint_substitution_rejected(self):
        for field in ('key_fingerprint','immutable_key_version_ref','original_anchor_fingerprint'):
            with self.subTest(field=field):
                r=record();r[field]='f'*64
                with self.assertRaises(CustodyDenied):bind(r,expected_record=record())
    def test_provenance_policy_and_enrollment_substitution_rejected(self):
        for field in ('provenance_digest','policy_digest','enrollment_operation_ref'):
            with self.subTest(field=field):
                r=record();r[field]='f'*64
                with self.assertRaises(CustodyDenied):bind(r,expected_record=record())
    def test_stale_epoch_rejected(self):
        r=record();r['authority_epoch']=2
        with self.assertRaises(CustodyDenied):bind(r,expected_record=record())
    def test_platform_substitution_rejected(self):
        with self.assertRaises(CustodyDenied):bind(record('ios'),expected_record=record('android'))
    def test_omitted_other_role_inventory_rejected(self):
        r=record();r['other_role_fingerprints']=[]
        with self.assertRaises(CustodyDenied):bind(r,expected_record=record())
    def test_bad_expected_record_rejected(self):
        r=record();r['accepted']=True
        with self.assertRaises(CustodyDenied):bind(record(),expected_record=r)
    def test_expected_object_hooks_never_run(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append('copy');raise AssertionError()
            def __eq__(self,other):touched.append('eq');raise AssertionError()
        with self.assertRaises(CustodyDenied):bind(record(),expected_record=Poison())
        self.assertEqual(touched,[])
if __name__=='__main__':unittest.main()
