"""I_Mortal public loader review fixtures; no native compile or execution."""
from pathlib import Path
import unittest
import review_python_broker_bootstrap as r

class Tests(unittest.TestCase):
    def setUp(self):
        self.source=(Path(__file__).resolve().parents[2]/'components/tee-secret-runtime/principal_exec.c').read_text()
        self.manifest={'files':{'opt/imortal-python31216/bin/python3.12':{}}}
    def test_existing_loader_reports_missing_assets_and_protocol_mismatch(self):
        value=r.review(self.manifest,self.source)
        self.assertEqual(set(value['required_principal_files_missing']),{'etc/imortal-openssl.cnf','etc/imortal/ca-bundle.pem'})
        self.assertIn('PRINCIPAL_SEQPACKET_CHANNELS_ARE_NOT_THREE_BROKER_PIPES',value['blockers'])
        self.assertFalse(value['reuse_existing_principal_loader_for_broker_allowed'])
    def test_adding_files_cannot_promote_bootstrap(self):
        self.manifest['files'].update({'etc/imortal-openssl.cnf':{},'etc/imortal/ca-bundle.pem':{}})
        value=r.review(self.manifest,self.source)
        self.assertEqual(value['required_principal_files_missing'],[])
        self.assertTrue(value['blockers'])
        for name in ('production_ready','live_signing_enabled','source_or_manifest_authenticates_runtime',
                     'reuse_existing_principal_loader_for_broker_allowed'):self.assertIs(value[name],False)
    def test_duplicate_literal_arrays_deny(self):
        with self.assertRaises(ValueError):r.review(self.manifest,self.source+'\nchar *const args[]={"x",NULL};')
    def test_computed_or_external_arguments_deny(self):
        for substitute in ('caller_arg','getenv("HOME")'):
            with self.subTest(substitute=substitute),self.assertRaises(ValueError):
                r.review(self.manifest,self.source.replace('"-I"',substitute))
    def test_argument_or_environment_downgrade_denied(self):
        for old,new in (('"-I"','"-i"'),('"LC_ALL=C"','"LD_PRELOAD=/tmp/arbitrary.so"'),
                        ('type==SOCK_SEQPACKET','type==SOCK_STREAM')):
            with self.subTest(old=old),self.assertRaises(ValueError):r.review(self.manifest,self.source.replace(old,new))
    def test_bad_or_unbounded_input_denied(self):
        for value in ({'files':{}},{'files':{'../secret':{}}},{'files':{'/etc/key':{}}}):
            with self.subTest(value=value),self.assertRaises(ValueError):r.review(value,self.source)
        with self.assertRaises(ValueError):r.review(self.manifest,'x'*32769)
if __name__=='__main__':unittest.main()
