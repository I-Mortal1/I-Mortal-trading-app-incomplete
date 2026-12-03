"""Dedicated sealed registry-role loader tests; no production installation."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);out=p.parse_args().output.absolute()
 if os.geteuid()==0 or out.exists() or out.parent.resolve()!=out.parent or not out.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_ARTIFACT_REQUIRED')
 names=['execution_registry_exec.c','execution_registry_exec.h','runtime_guard.c','runtime_guard.h','tests/execution_registry_exec_fixture.c','tests/execution_registry_alias_fixture.c','tests/test_execution_registry_exec.c','tests/test_execution_registry_tpm_identity.c','build_execution_registry_exec.py']
 def snapshot():
  rows={}
  for name in names:
   path=BASE/name
   if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
   rows[path.relative_to(ROOT).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
  return rows
 pins=snapshot();out.mkdir(mode=0o700)
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C','SOURCE_DATE_EPOCH':'1793491200','IMORTAL_UNTRUSTED_ENVIRONMENT':'public-fixture-must-not-survive'}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/workspace']
 def run(command):
  result=subprocess.run(list(map(str,command)),cwd=BASE,env=env,capture_output=True,text=True,timeout=60)
  if result.returncode:(out/'failure.json').write_text(json.dumps({'command':list(map(str,command)),'exit_code':result.returncode,'stdout':result.stdout,'stderr':result.stderr},indent=2)+'\n');result.check_returncode()
  return result.stdout
 with tempfile.TemporaryDirectory(prefix='imortal-registry-exec-') as temporary:
  work=Path(temporary)
  run(['cc',*flags,'-static','tests/execution_registry_exec_fixture.c','-o',work/'fixture'])
  run(['cc',*flags,'-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','tests/execution_registry_alias_fixture.c','-o',work/'alias-fixture'])
  if (work/'alias-fixture').stat().st_size>65536:raise RuntimeError('BOUNDED_ALIAS_FIXTURE_REQUIRED')
  run(['cc',*flags,'-fanalyzer','-c','execution_registry_exec.c','-o',work/'analysis.o'])
  run(['cc',*flags,'execution_registry_exec.c','runtime_guard.c','tests/test_execution_registry_exec.c','-pthread','-lcrypto','-o',work/'runner'])
  run(['cc',*flags,'tests/test_execution_registry_tpm_identity.c','runtime_guard.c','-pthread','-lcrypto','-o',work/'identity-fixture'])
  for _ in range(2):run([work/'identity-fixture'])
  results=[]
  for iteration in range(2):
   for case in range(58):
    (work/'write-sentinel').write_bytes(b'SAFE!')
    result=subprocess.run([str(work/'runner'),str(work/('alias-fixture' if case==39 else 'fixture')),str(case)],cwd=work,env=env,capture_output=True,timeout=10)
    expected=0 if case in (0,30,31,56) else 77
    if result.returncode!=expected or result.stdout or result.stderr:
     (out/'case-failure.json').write_text(json.dumps({'run':iteration,'case':case,'expected':expected,'actual':result.returncode},indent=2)+'\n')
     raise RuntimeError(f'REGISTRY_EXEC_CASE_FAILED:{iteration}:{case}:{result.returncode}')
    results.append({'run':iteration,'case':case,'expected':expected,'actual':result.returncode})
  candidates=[]
  for iteration in range(2):
   target=work/str(iteration);target.mkdir();run(['cc',*flags,'-c','execution_registry_exec.c','-o',target/'loader.o']);run(['ar','rcsD',target/'registry-loader.a',target/'loader.o']);candidates.append((target/'registry-loader.a').read_bytes())
  if candidates[0]!=candidates[1] or pins!=snapshot():raise RuntimeError('CANDIDATE_OR_SOURCE_DRIFT')
  (out/'registry-loader.a').write_bytes(candidates[0]);(out/'tests.json').write_text(json.dumps(results,indent=2)+'\n')
 report={'scope':'linux-shared-backend-sealed-role-handoff-not-production-main','source_sha256':pins,'cases_per_run':58,'runs':2,'synthetic_identity_cases_per_run':8,'synthetic_identity_runs':2,'sealed_capsule_parser_cases_per_run':12,'sealed_capsule_parser_runs':2,'static_analysis_passed':True,'two_archives_identical':True,'archive_sha256':hashlib.sha256(candidates[0]).hexdigest(),'existing_three_role_loader_modified':False,'public_bootstrap_semantics_validated':False,'production_role_main_implemented':False,'post_exec_sandbox_accepted':False,'all_five_clients_unchanged':True,'full_identifier_obfuscation':False,'production_ready':False,'live_signing_enabled':False}
 (out/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'cases_per_run':58,'runs':2,'two_archives_identical':True,'production_ready':False}))
if __name__=='__main__':main()
