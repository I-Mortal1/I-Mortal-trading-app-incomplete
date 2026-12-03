"""Regression for fail-closed session validation before lifecycle integration.

The source module intentionally imports the cryptographic/SNP stack. Extract only
the two tiny guarded methods from its AST so this test runs without installing or
loading those production dependencies.
"""
import ast
from pathlib import Path
import unittest


class CustodyDenied(Exception):
    pass


class SessionValidationLifecycleGateTests(unittest.TestCase):
    def setUp(self):
        source = (Path(__file__).resolve().parents[1]
                  / 'imortal_custody' / 'session_validation.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        owner = next(node for node in tree.body
                     if isinstance(node, ast.ClassDef) and node.name == 'ProtectedSessionValidation')
        methods = [node for node in owner.body
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and node.name in {'stage', 'apply'}]
        self.assertEqual({node.name for node in methods}, {'stage', 'apply'})
        for method in methods:
            first = method.body[0]
            self.assertIsInstance(first, ast.Raise)
            call = first.exc
            self.assertIsInstance(call, ast.Call)
            self.assertIsInstance(call.func, ast.Name)
            self.assertEqual(call.func.id, 'CustodyDenied')
            self.assertEqual(ast.literal_eval(call.args[0]),
                             'ACCOUNT_LIFECYCLE_CURRENTNESS_REQUIRED')
        extracted = ast.ClassDef(name='SourceMethods', bases=[], keywords=[],
                                 body=methods, decorator_list=[])
        module = ast.fix_missing_locations(ast.Module(body=[extracted], type_ignores=[]))
        namespace = {'CustodyDenied': CustodyDenied}
        exec(compile(module, '<session-validation-guard-methods>', 'exec'), namespace)
        self.validation = namespace['SourceMethods']()

    def test_stage_denies_before_service_or_token_access(self):
        with self.assertRaisesRegex(
                CustodyDenied, '^ACCOUNT_LIFECYCLE_CURRENTNESS_REQUIRED$'):
            self.validation.stage(subject=object(), token=object())

    def test_apply_denies_before_request_or_root_access(self):
        with self.assertRaisesRegex(
                CustodyDenied, '^ACCOUNT_LIFECYCLE_CURRENTNESS_REQUIRED$'):
            self.validation.apply(plan=object(), challenge=object(), root_receipt=object())


if __name__ == '__main__':
    unittest.main()
