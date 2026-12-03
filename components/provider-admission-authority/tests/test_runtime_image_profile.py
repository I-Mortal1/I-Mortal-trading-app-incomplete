"""I_Mortal operator image selection rejection cases, not release approval."""
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from runtime_image_profile import select_runtime_components,PROVIDERS,HOST
class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.core={'imortal_custody/m'+str(i)+'.cpython-312-x86_64-linux-gnu.so':'a'*64 for i in range(130)};self.core[HOST]='b'*64
        self.providers={p:'c'*64 for p in PROVIDERS};self.libraries={'libraries/cryptography/__init__.py':'d'*64}
    def test_device_host_excluded_and_compiled_core_retained(self):
        result=select_runtime_components(self.core,self.providers,self.libraries);self.assertEqual(len(result),134);self.assertFalse(any(HOST in n for n in result))
    def test_plaintext_first_party_denied(self):
        self.core.pop(next(iter(self.core)));self.core['imortal_custody/keys.py']='a'*64
        with self.assertRaises(ValueError):select_runtime_components(self.core,self.providers,self.libraries)
    def test_unknown_provider_denied(self):
        self.providers['plugin.so']='e'*64
        with self.assertRaises(ValueError):select_runtime_components(self.core,self.providers,self.libraries)
    def test_canonical_path_and_hidden_file_checks(self):
        for name in ('libraries/cryptography/../keys.py','libraries/cryptography/.env','/libraries/cryptography/x.py','libraries/cryptography//x.py','libraries/cryptography\\x.py'):
            with self.subTest(name=name),self.assertRaises(ValueError):select_runtime_components(self.core,self.providers,{name:'a'*64})
    def test_unknown_library_or_fixture_denied(self):
        for name in ('libraries/shell_runner/__init__.py','libraries/cryptography/tests/key.py','libraries/cryptography/x.pyc'):
            with self.subTest(name=name),self.assertRaises(ValueError):select_runtime_components(self.core,self.providers,{name:'a'*64})
    def test_unpinned_inputs_denied(self):
        for value in ('A'*64,'a'*63,True,None):
            with self.subTest(value_type=type(value).__name__),self.assertRaises(ValueError):select_runtime_components(self.core,self.providers,{'libraries/cryptography/__init__.py':value})
    def test_exact_current_core_profile_required(self):
        self.core.pop(HOST)
        with self.assertRaises(ValueError):select_runtime_components(self.core,self.providers,self.libraries)
    def test_custody_package_escape_denied(self):
        self.core.pop(next(iter(self.core)));self.core['other_package/exec.cpython-312-x86_64-linux-gnu.so']='a'*64
        with self.assertRaises(ValueError):select_runtime_components(self.core,self.providers,self.libraries)
if __name__=='__main__':unittest.main()
