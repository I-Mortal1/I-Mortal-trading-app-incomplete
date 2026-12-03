"""I_Mortal guard-prefix tests; never execute legacy compiler/fixture body."""
import ast,json,runpy,subprocess,sys,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
BUILDER=ROOT/'components/tee-channel/build_registry_candidate.py'
class Guard(unittest.TestCase):
    def test_builder_denies_before_parsing_or_spawning_checker(self):
        with (patch('argparse.ArgumentParser') as parser,
              patch.object(subprocess,'run') as run):
            with self.assertRaisesRegex(SystemExit,'^I_Mortal_PREBUILD_SECURITY_DENIED$'):
                runpy.run_path(str(BUILDER),run_name='__main__')
            parser.assert_not_called()
            run.assert_not_called()

    def prefix(self):
        tree=ast.parse(BUILDER.read_text())
        gates=[i for i,node in enumerate(tree.body) if isinstance(node,ast.Try) and 'I_Mortal_PREBUILD_SECURITY_DENIED' in ast.unparse(node)]
        self.assertEqual(len(gates),1);end=gates[0]
        # The executed prefix contains imports/argparse only before this guard.
        # No output mkdir, TemporaryDirectory or compiler/fixture body is run.
        self.assertNotIn('mkdir(',ast.unparse(ast.Module(body=tree.body[:end],type_ignores=[])))
        # Exercise the retained checker protocol separately from the entry hold.
        self.assertEqual(ast.unparse(tree.body[1]),"raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')")
        return compile(ast.Module(body=tree.body[:1]+tree.body[2:end+1],type_ignores=[]),str(BUILDER),'exec')
    def invoke(self,stdout,code=1,stderr=''):
        with patch.object(sys,'argv',[str(BUILDER),'--output',str(ROOT/'artifacts/I_Mortal-transport-prebuild-guard-20261106/never-created')]),patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],code,stdout,stderr)) as run:
            with self.assertRaisesRegex(SystemExit,'^I_Mortal_PREBUILD_SECURITY_DENIED$'):
                exec(self.prefix(),{'__file__':str(BUILDER),'__name__':'__main__'})
            self.assertEqual(run.call_count,1)
            self.assertEqual(run.call_args.args[0],[sys.executable,'-I','-B','-S',str(ROOT/'tools/check_prebuild_security.py')])
    def test_current_denial(self):self.invoke(json.dumps(dict(build_allowed=False)))
    def test_nonzero_exit_overrides_claim(self):self.invoke(json.dumps(dict(build_allowed=True)),1)
    def test_boolean_like_claim_denies(self):self.invoke(json.dumps(dict(build_allowed=1)),0)
    def test_missing_or_malformed_claim_denies(self):
        for text in ('{}','not json','[]'):
            with self.subTest(value=text):self.invoke(text,0)
    def test_conflicting_or_incomplete_positive_claim_denies(self):
        for text in (
            '{"build_allowed":false,"build_allowed":true,"errors":[],"blockers":[]}',
            '{"build_allowed":true}',
            '{"build_allowed":true,"errors":[],"blockers":["pending"]}',
            '{"build_allowed":true,"errors":["invalid"],"blockers":[]}',
        ):
            with self.subTest(value=text):self.invoke(text,0)
    def test_oversized_checker_response_denies(self):
        self.invoke('{"build_allowed":true,"errors":[],"blockers":[]}' + ' ' * 65536,0)
    def test_checker_stderr_denies_positive_claim(self):
        self.invoke('{"build_allowed":true,"errors":[],"blockers":[]}',0,'public fixture diagnostic')
if __name__=='__main__':unittest.main()
