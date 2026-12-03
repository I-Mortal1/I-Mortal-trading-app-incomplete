"""I_Mortal staged spawn ordering and kernel-authenticated notice fixtures."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(args):
  p=subprocess.run(args,env=env,close_fds=True,capture_output=True,text=True,timeout=60);assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr);return p.stdout
 units=[BASE/'provider_staged_spawn.c',BASE/'tests/test_provider_staged_spawn.c']
 names={Path(__file__).relative_to(ROOT).as_posix()}
 for unit in units:
  deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
  for dep in deps:
   p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE) and p.suffix in ('.c','.h');names.add(p.relative_to(ROOT).as_posix())
 snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sorted(names)}
 before=snapshot();assert not re.search(r'\b(?:system|popen|execve|execvp|getenv|setenv|printf|fprintf|EVP_PKEY_sign|EVP_PKEY_get_raw_private_key)\s*\(',units[0].read_text())
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-staged-spawn-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols=run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]);assert {x.split()[-1] for x in symbols.splitlines()}=={'imortal_provider_staged_spawn','imortal_provider_staged_ready'}
  exe=tmp/'fixture';run(['/usr/bin/cc',*flags,'-fanalyzer',*map(str,units),'-pthread','-o',str(exe)])
  for repeat in range(2):
   for case in range(21):assert run([str(exe),str(case)])==''
 assert before==snapshot()
 report=dict(title='I_Mortal staged child readiness software verification',source_sha256=before,actual_clone3_pidfd_scenarios=42,stage_runs_before_notice_and_release=True,parent_death_signal_rechecked_after_stage=True,entry_counters_zero_before_release=True,scm_credentials_actual_child_writer_required=True,scope_and_exact_frame_required=True,descriptor_replacement_denied=True,single_thread_and_same_process_required=True,one_attempt_and_one_notice=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),strict_warnings_and_analyzer=True,root_namespace_staging_implemented=False,independent_admission_implemented=False,three_role_guardian_integration=False,production_launcher_installed=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,credentials_accessed=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-staged-spawn-20261103-r3';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
