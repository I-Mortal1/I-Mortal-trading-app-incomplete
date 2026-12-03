"""I_Mortal operator-only cross-host replay preflight checks."""
import argparse,hashlib,importlib.util,io,json,os,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];DIR=ROOT/'tools/release-hardening'
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',type=Path,default=ROOT/'artifacts/I_Mortal-replay-pair-preflight-20261103-r9')
parser.add_argument('--renewed-replay-build-inputs',action='store_true',help='Check only the fixed rebuilt candidates; never selects or approves deployment.')
args=parser.parse_args();out=args.output.absolute()
assert out.resolve()==out and out.is_relative_to(ROOT/'artifacts') and out.is_dir()
target=out/('operator-'+('windows'if os.name=='nt'else'linux')+'.json')
assert not target.exists()
spec=importlib.util.spec_from_file_location('imortal_pair_checker',DIR/'replay_pair_preflight.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
sources=[Path(__file__),DIR/'replay_pair_preflight.py',DIR/'test_replay_pair_preflight.py'];snapshot=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()for p in sources}
plans=('deployment/production-completion/I_Mortal-replay-native-rebuild.pending.json','deployment/production-completion/I_Mortal-replay-go-rebuild.pending.json') if args.renewed_replay_build_inputs else m.PLANS
before=snapshot();suite=unittest.defaultTestLoader.discover(str(DIR),pattern='test_replay_pair_preflight.py');stream=io.StringIO();tests=unittest.TextTestRunner(stream=stream,verbosity=1).run(suite);assert tests.wasSuccessful()and tests.testsRun==26 and not tests.skipped,stream.getvalue();result=m.validate(ROOT,plans=plans);assert before==snapshot();result.update(operator_host='windows'if os.name=='nt'else'linux',tests_passed=tests.testsRun,tests_skipped=len(tests.skipped),checker_source_sha256=before,renewed_replay_build_inputs_checked=args.renewed_replay_build_inputs,canonical_rollout_selection_changed=False)
with target.open('x',encoding='utf-8')as file:file.write(json.dumps(result,indent=2)+'\n')
with (out/('tests-'+result['operator_host']+'.txt')).open('x',encoding='utf-8')as file:file.write(stream.getvalue())
print(json.dumps({k:v for k,v in result.items()if k not in ['input_sha256','checker_source_sha256']}))
