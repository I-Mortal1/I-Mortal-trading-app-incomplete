"""I_Mortal diagnostic public result tests; no compiler/runtime invocation."""
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('I_Mortal_syscall_operator_profile',
    Path(__file__).with_name('verify-analysis-syscalls.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class Tests(unittest.TestCase):
    def row(self):return dict(checks=42,thread_created_and_inherited_filter=True,uid=1000)
    def reject(self,row,uid=1000):
        with self.assertRaisesRegex(ValueError,'^EXACT_REVIEWED_NATIVE_DIAGNOSTIC_REQUIRED$'):
            module.verify_native_result(row,uid)
    def test_current_exact_profile_accepted(self):
        self.assertIsNone(module.verify_native_result(self.row(),1000))
    def test_legacy_or_incomplete_count_denied(self):
        for count in (32,41,43,42.0,True):self.reject({**self.row(),'checks':count})
    def test_thread_positive_must_be_exact_true(self):
        for value in (False,1,'true',None):self.reject({**self.row(),'thread_created_and_inherited_filter':value})
    def test_identity_must_be_exact_nonroot_integer(self):
        for value in (0,1001,1000.0,True,'1000'):self.reject({**self.row(),'uid':value})
        for uid in (0,-1,1000.0,True):self.reject(self.row(),uid)
    def test_unknown_or_missing_fields_denied(self):
        self.reject({**self.row(),'accepted':True})
        row=self.row();del row['uid'];self.reject(row)


if __name__=='__main__':unittest.main(verbosity=2)
