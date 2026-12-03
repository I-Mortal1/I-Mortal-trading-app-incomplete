"""I_Mortal retired enrollment public-only denial checks; no secret fixtures."""
import ast,contextlib,io,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class RetiredEnrollmentTests(unittest.TestCase):
    def trees(self):
        for name in ['configure-market-data.py','configure-history-data.py','check-uniswap-connection.py','check-transak-connection.py']:
            yield ast.parse((ROOT/'scripts'/name).read_text(encoding='utf-8'))
    def test_only_reviewed_top_level_statements_remain(self):
        for tree in self.trees():
            self.assertEqual([type(n).__name__ for n in tree.body],['Expr','Import','FunctionDef','If'])
            self.assertIsInstance(tree.body[0].value,ast.Constant)
            startup=tree.body[-1]
            self.assertEqual(ast.unparse(startup.test),"__name__ == '__main__'")
            self.assertEqual(len(startup.body),1);self.assertFalse(startup.orelse)
            self.assertEqual(ast.unparse(startup.body[0]),'raise SystemExit(main())')
    def test_only_stderr_dependency_remains(self):
        for tree in self.trees():
            imports=[node for node in ast.walk(tree) if isinstance(node,(ast.Import,ast.ImportFrom))]
            self.assertEqual(len(imports),1)
            self.assertIsInstance(imports[0],ast.Import)
            self.assertEqual([(a.name,a.asname) for a in imports[0].names],[('sys',None)])
    def test_main_is_fixed_denial_without_prompt_or_sdk(self):
        for tree in self.trees():
            main=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='main')
            self.assertEqual(len(main.body),2)
            self.assertIsInstance(main.body[1],ast.Return)
            self.assertEqual(ast.literal_eval(main.body[1].value),78)
            call=main.body[0].value
            self.assertIsInstance(call,ast.Call);self.assertEqual(call.func.id,'print')
            self.assertEqual(ast.literal_eval(call.args[0]),'PROTECTED_CREDENTIAL_ENROLLMENT_REQUIRED; legacy plaintext credential paths are disabled.')
    def test_isolated_fixed_body_denies_without_sensitive_ports(self):
        for tree in self.trees():
            main=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='main')
            import sys
            namespace={'sys':sys,'__builtins__':{'print':print}}
            # Execute only the reviewed two-statement function, never script startup.
            self.assertEqual(len(main.body),2)
            self.assertIsInstance(main.body[0].value,ast.Call)
            self.assertEqual(main.body[0].value.func.id,'print')
            with contextlib.redirect_stderr(io.StringIO()) as output:
                exec(compile(ast.Module(body=[main],type_ignores=[]),'<public-denial-fixture>','exec'),namespace)
                self.assertEqual(namespace['main'](),78)
            self.assertEqual(output.getvalue(),'PROTECTED_CREDENTIAL_ENROLLMENT_REQUIRED; legacy plaintext credential paths are disabled.\n')
if __name__=='__main__':unittest.main(verbosity=2)
