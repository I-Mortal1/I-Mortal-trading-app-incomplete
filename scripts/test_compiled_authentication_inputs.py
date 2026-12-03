"""Pure runner input guards; no native module, key or cloud operation is loaded."""
import ast
import hashlib
import json
import os
from pathlib import Path
import sysconfig
import tempfile
import types
import unittest

PATH=Path(__file__).with_name('test-compiled-authentication.py')
tree=ast.parse(PATH.read_text())
module=types.ModuleType('authentication_runner_guards')
exec(compile(ast.Module(body=[node for node in tree.body if isinstance(node,(ast.Import,ast.ImportFrom,ast.FunctionDef))],type_ignores=[]),str(PATH),'exec'),module.__dict__)

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.abi=sysconfig.get_config_var('SOABI')
        self.names=['imortal_host.'+self.abi+'.so','imortal_custody/__init__.'+self.abi+'.so']
        self.row=dict(soabi=self.abi,artifacts=dict.fromkeys(self.names,'a'*64),sources=dict.fromkeys(['components/linux-device-host/host.py','components/tee-wallet-custody/imortal_custody/__init__.py'],'b'*64))
    def parse(self,row=None):return module.parse_inventory(json.dumps(self.row if row is None else row).encode())
    def test_exact_public_inventory(self):self.assertEqual(self.parse(),self.row)
    def test_duplicate_fields_denied(self):
        raw=json.dumps(self.row).encode()[:-1]+b',"soabi":"duplicate"}'
        with self.assertRaises(SystemExit):module.parse_inventory(raw)
    def test_nonfinite_and_wrong_abi_denied(self):
        with self.assertRaises(SystemExit):module.parse_inventory(b'{"unexpected": NaN}')
        with self.assertRaises(SystemExit):self.parse({**self.row,'soabi':'wrong'})
    def test_arbitrary_sources_and_missing_correspondence_denied(self):
        for name in ('../secret','/tmp/secret','.env','components/tee-wallet-custody/imortal_custody/../secret.py'):
            row={**self.row,'sources':{**self.row['sources'],name:'a'*64}}
            with self.subTest(name=name),self.assertRaises(SystemExit):self.parse(row)
        row={**self.row,'artifacts':{**self.row['artifacts'],'imortal_custody/extra.'+self.abi+'.so':'a'*64}}
        with self.assertRaises(SystemExit):self.parse(row)
    def test_artifact_path_and_bad_hash_denied(self):
        for name,pin in (('../unexpected.so','a'*64),('arbitrary.so','a'*64),(self.names[0],'bad')):
            row={**self.row,'artifacts':{**self.row['artifacts'],name:pin}}
            with self.subTest(name=name),self.assertRaises(SystemExit):self.parse(row)
    def test_regular_bounded_bytes_and_hardlink_denial(self):
        path=self.root/'input';path.write_bytes(b'public')
        self.assertEqual(module.regular_bytes(path,6),b'public')
        with self.assertRaises(SystemExit):module.regular_bytes(path,5)
        os.link(path,self.root/'second')
        with self.assertRaises(SystemExit):module.regular_bytes(path,6)
    def test_symlink_denied(self):
        target=self.root/'input';target.write_bytes(b'public');link=self.root/'link';link.symlink_to(target)
        with self.assertRaises(SystemExit):module.regular_bytes(link,100)
    def fixture(self):
        for name in [*self.names,'inventory.json']:
            path=self.root/name;path.parent.mkdir(exist_ok=True);path.write_bytes(b'public fixture')
    def test_closed_tree_accepts_exact_and_rejects_extra_empty_directory(self):
        self.fixture();module.candidate_tree(self.root,self.names)
        (self.root/'unexpected-empty').mkdir()
        with self.assertRaisesRegex(SystemExit,'Candidate directory set changed'):module.candidate_tree(self.root,self.names,True)
    def test_closed_tree_rejects_added_file_or_link(self):
        self.fixture();extra=self.root/'extra';extra.write_bytes(b'unexpected')
        with self.assertRaises(SystemExit):module.candidate_tree(self.root,self.names)
        extra.unlink();extra.symlink_to(self.root/'imortal_custody',target_is_directory=True)
        with self.assertRaisesRegex(SystemExit,'Candidate links'):module.candidate_tree(self.root,self.names)

if __name__=='__main__':unittest.main()
