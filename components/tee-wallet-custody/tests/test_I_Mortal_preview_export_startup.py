"""I_Mortal Apple tool startup SOURCE checks; no imports/assets/builds."""
import ast,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
SCRIPTS={'build-apple-wallet-preview.py':['build'],'build-safari-extension.py':['build'],'apple-native-ci.py':['run_checks','main'],'package-apple-native-checks.py':['build']}
class PreviewExportStartupTests(unittest.TestCase):
    def trees(self):
        for name,functions in SCRIPTS.items():yield ast.parse((ROOT/'scripts'/name).read_text(encoding='utf-8')),functions
    def test_fixed_denial_is_first_executable_statement(self):
        for tree,_ in self.trees():
            self.assertIsInstance(tree.body[0],ast.Expr)
            self.assertIsInstance(tree.body[0].value,ast.Constant)
            denial=tree.body[1];self.assertIsInstance(denial,ast.Raise)
            self.assertEqual(ast.unparse(denial),"raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')")
    def test_denial_precedes_all_imports_and_catalog_reads(self):
        for tree,_ in self.trees():
            denial=tree.body[1]
            for node in ast.walk(tree):
                if isinstance(node,(ast.Import,ast.ImportFrom)) or isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr in {'read_text','read_bytes','write_text','mkdir','run'}:
                    self.assertLess(denial.lineno,node.lineno)
    def test_direct_build_function_retains_first_statement_denial(self):
        for tree,names in self.trees():
            for name in names:
                function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
                self.assertEqual(ast.unparse(function.body[0]),"raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')")
if __name__=='__main__':unittest.main(verbosity=2)
