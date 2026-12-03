"""I_Mortal HSM wrapper JIT denial before property access or callbacks."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tee-wallet-custody'))
import guarded_hsm
from imortal_custody.common import CustodyDenied


class Untouched:
    def __getattribute__(self,name):
        raise AssertionError('property access before admission')


class Tests(unittest.TestCase):
    def test_denies_before_self_or_input_inspection(self):
        with self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            guarded_hsm.ExecutionHsmSigner.sign(Untouched(),Untouched(),Untouched())

    def test_denies_before_bound_invoker(self):
        calls=[]
        obj=object.__new__(guarded_hsm.ExecutionHsmSigner)
        def unexpected(*args):
            calls.append('invoker'); raise AssertionError('invoker called')
        obj._invoke=unexpected
        with self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            obj.sign(b'public digest is never inspected',{'approved':True,'jit_accepted':True})
        self.assertEqual(calls,[])


    def test_returning_outer_gate_still_denies_without_self_or_inputs(self):
        with patch.object(guarded_hsm,'require_accepted_treasury_jit_signing',return_value=None):
            with self.assertRaisesRegex(CustodyDenied,'^INDEPENDENT_THRESHOLD_ADAPTER_REQUIRED$'):
                guarded_hsm.ExecutionHsmSigner.sign(Untouched(),Untouched(),Untouched())

    def test_returning_outer_gate_never_reaches_bound_invoker(self):
        calls=[]
        obj=object.__new__(guarded_hsm.ExecutionHsmSigner)
        obj._invoke=lambda *args:calls.append('unexpected')
        with patch.object(guarded_hsm,'require_accepted_treasury_jit_signing',return_value=None):
            with self.assertRaisesRegex(CustodyDenied,'^INDEPENDENT_THRESHOLD_ADAPTER_REQUIRED$'):
                obj.sign(b'public',{})
        self.assertEqual(calls,[])


if __name__=='__main__': unittest.main(verbosity=2)
