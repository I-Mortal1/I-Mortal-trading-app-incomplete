"""I_Mortal public inspection scope/revocation fixtures; no keys or providers."""
import unittest
import test_model_inspection_port as fixture
from imortal_custody.common import CustodyDenied

class Tests(unittest.TestCase):
    def case(self):case=fixture.PortTests();case.setUp();return case
    def test_registry_cannot_mutate_scope_used_later(self):
        case=self.case();seen=[]
        def current(subject,fingerprint,scope,now):
            seen.append(dict(scope));scope['subject_digest']='f'*64;return True
        case.port.registry.is_current=current
        self.assertTrue(case.run_port()['accepted'])
        self.assertTrue(seen);self.assertTrue(all(scope==case.scope for scope in seen))
    def test_scope_substitution_after_inspection_denies_receipt(self):
        case=self.case();original=case.port.inspector.inspect
        def inspect(**kw):
            lease=original(**kw);kw['scope']['subject_digest']='f'*64;return lease
        case.port.inspector.inspect=inspect
        with self.assertRaises(CustodyDenied):case.run_port()
        self.assertEqual(case.seen,{'e'*64})
    def test_revocation_during_nonce_consumption_denies_and_preserves_burn(self):
        case=self.case();consume=case.port.registry.consume
        def revoke(*args):
            result=consume(*args);case.current=False;return result
        case.port.registry.consume=revoke
        with self.assertRaises(CustodyDenied):case.run_port()
        self.assertEqual(case.seen,{'e'*64})
        case.current=True;case.port.registry.consume=consume
        with self.assertRaises(CustodyDenied):case.run_port()
        self.assertEqual(case.seen,{'e'*64})

if __name__=='__main__':unittest.main()
