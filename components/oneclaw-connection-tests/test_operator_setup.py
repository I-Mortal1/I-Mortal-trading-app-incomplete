"""I_Mortal retired enrollment source checks; never import provider setup."""
import ast
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'local-trading-agent/scripts/configure-oneclaw.py'


class RetiredSetupSourceTests(unittest.TestCase):
    def test_no_credential_transport_or_storage_capabilities(self):
        tree = ast.parse(SOURCE.read_text(encoding='utf-8'))
        imports = [node.names[0].name for node in tree.body
                   if isinstance(node, ast.Import)]
        self.assertEqual(imports, ['json', 'sys'])
        self.assertFalse(any(isinstance(node, ast.ImportFrom)
                             for node in ast.walk(tree)))
        definitions = [node.name for node in tree.body
                       if isinstance(node, (ast.FunctionDef, ast.ClassDef))]
        self.assertEqual(definitions, ['main'])
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef))
        self.assertEqual(len(main.body), 2)
        self.assertIsInstance(main.body[-1], ast.Return)
        self.assertEqual(main.body[-1].value.value, 2)
        calls = [ast.unparse(node.func) for node in ast.walk(main)
                 if isinstance(node, ast.Call)]
        self.assertEqual(sorted(calls), ['json.dumps', 'print'])
        payload = next(node.args[0] for node in ast.walk(main)
                       if isinstance(node, ast.Call)
                       and ast.unparse(node.func) == 'json.dumps')
        self.assertEqual(ast.literal_eval(payload), {
            'status': 'PROTECTED_PROVIDER_ENROLLMENT_REQUIRED',
            'nativeActivated': False, 'canTrade': False})


if __name__ == '__main__':
    unittest.main()
