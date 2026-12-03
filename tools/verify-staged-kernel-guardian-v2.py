"""I_Mortal staged coordinator bound to actual directory/kernel guardian observations."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(args):
  p=subprocess.run(args,env=env,close_fds=True,capture_output=True,text=True,timeout=90);assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr);return p.stdout
 modules=['receiver_staged_guardian_v2','provider_staged_group','provider_staged_spawn','receiver_guardian_adapter','receiver_cgroup_binding','receiver_cgroup_observer']
 units=[BASE/(n+'.c') for n in modules];tests=[BASE/'tests/test_receiver_staged_guardian_v2.c',BASE/'tests/test_provider_staged_group.c']
 names={Path(__file__).relative_to(ROOT).as_posix()}
 for unit in units+tests:
  deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
  for dep in deps:
   p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE) and p.suffix in ('.c','.h');names.add(p.relative_to(ROOT).as_posix())
 snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sorted(names)}
 before=snapshot();assert not re.search(r'\b(?:open|read|write|system|popen|execve|getenv|setenv|printf|fprintf|EVP_PKEY_sign|EVP_PKEY_get_raw_private_key)\s*\(',units[0].read_text())
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-staged-kernel-guardian-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols=run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]);assert {x.split()[-1] for x in symbols.splitlines()}=={'imortal_receiver_staged_guardian_v2_run','imortal_receiver_staged_guardian_v2_observe'}
  for index,test in enumerate(tests):
   exe=tmp/str(index);run(['/usr/bin/cc',*flags,'-fanalyzer',*map(str,units),str(test),'-o',str(exe)])
   for repeat in range(2):
    for case in range(16 if index==0 else 22):assert run([str(exe),str(case)])==''
 assert before==snapshot()
 report=dict(title='I_Mortal staged kernel guardian binding software verification',source_sha256=before,actual_populated_cgroup_denial_runs=32,staged_group_regression_runs=44,actual_directory_bound_kernel_observer_used=True,upstream_empty_callback_rejected=True,public_scopes_entries_and_pins_snapshotted_before_callbacks=True,populated_group_starts_no_roles_and_requests_no_stop=True,reentry_and_missing_ports_denied=True,strict_warnings_and_analyzer=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),new_boundary_forbidden_api_scan_passed=True,positive_empty_group_accepted=False,independent_guardian_services_accepted=False,actual_root_staging_implemented=False,fixed_receiver_loader_and_fd10_integration=False,immutable_image_or_launcher_updated=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-staged-kernel-guardian-20261103';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
