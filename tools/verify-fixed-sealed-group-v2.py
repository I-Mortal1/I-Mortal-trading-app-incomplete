"""I_Mortal fixed guardian composition; bounded software fixtures, not admission."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 modules=['receiver_sealed_group_v2','receiver_guardian_group_v2','receiver_guardian_adapter','receiver_cgroup_binding','receiver_cgroup_observer','receiver_role_group_v2','receiver_role_group','provider_group','provider_spawn','receiver_sealed_entry_v2','runtime_guard','receiver_root_policy','receiver_isolated_exec','receiver_exec','principal_exec','control_exec_v2']
 units=[BASE/(n+'.c') for n in modules]+[BASE/'tests/test_receiver_sealed_group_v2.c']
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(args):
  p=subprocess.run(args,env=env,close_fds=True,capture_output=True,text=True,timeout=90)
  assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr)
  return p.stdout
 names={Path(__file__).relative_to(ROOT).as_posix()}
 for unit in units:
  deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
  for dep in deps:
   p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE) and p.suffix in ('.c','.h');names.add(p.relative_to(ROOT).as_posix())
 snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sorted(names)}
 before=snapshot()
 assert not re.search(r'\b(?:open|openat|read|write|getenv|setenv|system|popen|execve|fork|printf|fprintf|EVP_PKEY_sign)\s*\(',units[0].read_text())
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-fixed-sealed-group-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  missing=subprocess.run(['/usr/bin/cc',*flags,*map(str,units),'-Wl,--wrap=imortal_receiver_guardian_group_v2_run','-Wl,--wrap=imortal_receiver_sealed_node_v2','-Wl,--wrap=imortal_receiver_sealed_principal_v2','-Wl,--wrap=imortal_receiver_sealed_control_v2','-lcrypto','-o',str(tmp/'must-not-link')],env=env,close_fds=True,capture_output=True,text=True,timeout=90)
  assert missing.returncode and 'imortal_receiver_role_root_enter_v2' in missing.stderr and not (tmp/'must-not-link').exists()
  symbols=run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]);assert {line.split()[-1] for line in symbols.splitlines()}=={'imortal_receiver_sealed_group_v2_run','imortal_receiver_sealed_group_v2_observe'}
  for actual in (False,True):
   exe=tmp/('real-denial' if actual else 'synthetic-ports')
   wraps=['-Wl,--wrap=imortal_receiver_sealed_'+n+'_v2' for n in ('node','principal','control')]+['-Wl,--wrap=imortal_receiver_role_root_enter_v2']
   run(['/usr/bin/cc',*flags,*(['-DREAL_GUARDIAN'] if actual else []),*map(str,units),*wraps,*([] if actual else ['-Wl,--wrap=imortal_receiver_guardian_group_v2_run']),'-lcrypto','-o',str(exe)])
   for repeat in range(2):
    for case in ([20] if actual else list(range(20))+[21,22,23,24,25,26,27]):assert run([str(exe),str(case)])==''
 assert before==snapshot()
 report=dict(title='I_Mortal fixed sealed guardian composition software verification',source_sha256=before,synthetic_port_real_pidfd_runs=54,real_populated_cgroup_denial_runs=2,compiled_entries_fixed=True,public_plans_snapshotted_before_callbacks=True,all_three_fixed_entry_counters_required_for_positive_cases=True,prepare_denials_require_zero_entries=True,second_attempt_denied=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),new_boundary_forbidden_api_scan_passed=True,positive_guardian_and_sealed_entries_link_wrapped=True,real_loader_execution_in_this_fixture=False,real_independent_empty_cgroup_accepted=False,mandatory_root_adapter_missing_link_denied=True,non_one_root_adapter_results_deny_all_entries=True,adapter_policy_rewrites_deny_all_entries=True,approved_namespace_staging=False,installed_or_in_immutable_image=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-fixed-sealed-group-20261103-r5';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
