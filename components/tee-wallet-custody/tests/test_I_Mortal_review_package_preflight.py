"""I_Mortal operator preflight fixtures: no artifact reads/builders/archives."""
import ast,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class ReviewPackagePreflight(unittest.TestCase):
    def function(self,name):
        tree=ast.parse((ROOT/'scripts'/name).read_text(encoding='utf-8'))
        return next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='package')
    def test_mail_output_rejection_precedes_loader_and_snapshot(self):
        function=self.function('package-mail-guest-review.py')
        self.assertEqual(ast.unparse(function.body[0]),'output = Path(output)')
        self.assertIsInstance(function.body[1],ast.If)
        self.assertIn("raise ValueError('fresh output required')",ast.unparse(function.body[1]))
        self.assertIn('spec_from_file_location',ast.unparse(function.body[2]))
    def test_account_preflight_precedes_dependency_calls(self):
        function=self.function('package-account-access-guest-review.py')
        self.assertIsInstance(function.body[0],ast.For)
        self.assertIn("ROOT / 'artifacts'",ast.unparse(function.body[0]))
        self.assertEqual(ast.unparse(function.body[1]),"if output.exists():\n    raise ValueError('FRESH_PACKAGE_REQUIRED')")
        self.assertIn("load('mail_review_package'",ast.unparse(function.body[2]))
    def test_invalid_mail_output_denies_without_dependency_ports(self):
        function=self.function('package-mail-guest-review.py')
        prefix=ast.Module(body=function.body[:2],type_ignores=[])
        class InvalidPath:
            def is_absolute(self):return False
        namespace={'output':'public-relative-fixture','Path':lambda value:InvalidPath(),'ValueError':ValueError,'__builtins__':{}}
        with self.assertRaisesRegex(ValueError,'^fresh output required$'):
            exec(compile(prefix,'<public-preflight-fixture>','exec'),namespace)
if __name__=='__main__':unittest.main(verbosity=2)
