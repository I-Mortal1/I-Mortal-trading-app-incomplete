import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('sql_review',Path(__file__).with_name('test-compiled-sql-admission.py'))
review=importlib.util.module_from_spec(spec);spec.loader.exec_module(review)

class Tests(unittest.TestCase):
    def test_expected_public_source_paths(self):
        names=('components/tee-wallet-custody/imortal_custody/account_devices.py','components/linux-device-host/host.py')
        result=review.source_paths({'sources':dict.fromkeys(names,'a'*64)})
        self.assertEqual(set(result),{review.ROOT/name for name in names})
    def test_arbitrary_or_traversing_sources_are_denied_before_reads(self):
        for name in ('../secret.py','/tmp/secret.py','components/tee-wallet-custody/imortal_custody/../.env','components/tee-wallet-custody/imortal_custody/.env','components/linux-device-host/credentials.py'):
            with self.subTest(name=name),self.assertRaises(ValueError):review.source_paths({'sources':{name:'a'*64}})
    def test_malformed_or_empty_source_inventory_denied(self):
        for row in ({},{'sources':{}},{'sources':[]},{'sources':{'components/linux-device-host/host.py':'bad'}}):
            with self.assertRaises(ValueError):review.source_paths(row)

if __name__=='__main__':unittest.main()
