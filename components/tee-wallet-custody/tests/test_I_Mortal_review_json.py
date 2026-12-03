"""I_Mortal metadata-only parser fixtures; no artifact/private reads."""
import ast,json,math,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class ReviewJsonTests(unittest.TestCase):
    def setUp(self):
        tree=ast.parse((ROOT/'scripts/package-account-access-guest-review.py').read_text(encoding='utf-8'))
        function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='review_json')
        namespace={'json':json,'math':math};exec(compile(ast.Module(body=[function],type_ignores=[]),'<public-json-parser>','exec'),namespace);self.parse=namespace['review_json']
    def deny(self,raw):
        with self.assertRaisesRegex(ValueError,'^REVIEW_JSON_INVALID$'):self.parse(raw)
    def test_finite_timing_and_nested_objects_preserved(self):self.assertEqual(self.parse(b'{"elapsed":1.25,"nested":{"passed":false},"count":814}'),{'elapsed':1.25,'nested':{'passed':False},'count':814})
    def test_duplicate_root_and_nested_fields_denied(self):
        for raw in [b'{"passed":false,"passed":true}',b'{"x":{"a":1,"a":2}}']:self.deny(raw)
    def test_nonfinite_and_large_numbers_denied(self):
        for raw in [b'{"x":NaN}',b'{"x":Infinity}',b'{"x":1e999}',b'{"x":123456789012345678901}']:self.deny(raw)
    def test_bytes_size_utf8_and_root_shapes_denied(self):
        for raw in ['',b'',b'[]',b'null',b'\xff',b' '* (2*1024*1024+1)]:self.deny(raw)
    def test_depth_and_token_budgets_denied(self):
        self.deny(b'{"x":'+b'['*17+b'0'+b']'*17+b'}')
        self.deny(b'{"x":['+b'0,'*65536+b'0]}')
    def test_string_delimiters_do_not_consume_depth(self):self.assertEqual(self.parse(json.dumps({'text':'{['*100}).encode()),{'text':'{['*100})
if __name__=='__main__':unittest.main(verbosity=2)
