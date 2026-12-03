import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('mail_abi',Path(__file__).with_name('check-mail-runtime-abi.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class Tests(unittest.TestCase):
    def setUp(self):
        self.guest=dict(scope='untrusted-guest-runtime-configuration-only',
            inspection_status='PUBLIC_RUNTIME_CONFIGURATION_OBSERVED',architecture='x86_64',python_version='3.12.3')
    def test_wrong_minor_denied(self):
        self.assertFalse(module.assess(dict(soabi='cpython-313-x86_64-linux-gnu'),self.guest)['abi_compatible'])
    def test_same_abi_never_approves_trust(self):
        result=module.assess(dict(soabi='cpython-312-x86_64-linux-gnu'),self.guest)
        self.assertTrue(result['abi_compatible'])
        for key in ('release_approved','production_ready','hardware_attestation_verified','mailbox_authenticated'):
            self.assertIs(result[key],False)
    def test_failed_probe_or_wrong_architecture_denied(self):
        for changes in (dict(inspection_status='UNAVAILABLE'),dict(architecture='aarch64'),dict(scope='other')):
            self.assertFalse(module.assess(dict(soabi='cpython-312-x86_64-linux-gnu'),{**self.guest,**changes})['abi_compatible'])
    def test_invalid_values_denied(self):
        for version in (None,True,'3.12','3.12.3-extra'):
            self.assertFalse(module.assess(dict(soabi='cpython-312-x86_64-linux-gnu'),{**self.guest,'python_version':version})['abi_compatible'])


if __name__=='__main__':unittest.main()
