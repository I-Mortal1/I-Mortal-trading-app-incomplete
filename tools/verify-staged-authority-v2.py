"""I_Mortal staged fixed-authority descriptor handoff, no signing/admission."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(args):
  p=subprocess.run(args,env=env,close_fds=True,capture_output=True,text=True,timeout=90);assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr);return p.stdout
 units=[BASE/'receiver_staged_authority_v2.c',BASE/'control_authority_channel.c',BASE/'runtime_guard.c',BASE/'tests/test_receiver_staged_authority_v2.c']
 names={Path(__file__).relative_to(ROOT).as_posix()}
 for unit in units:
  deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
  for dep in deps:
   p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE) and p.suffix in ('.c','.h');names.add(p.relative_to(ROOT).as_posix())
 snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sorted(names)}
 before=snapshot();assert not re.search(r'\b(?:open|read|write|recv|recvmsg|send|sendmsg|system|popen|execve|getenv|setenv|printf|fprintf|EVP_PKEY_sign|EVP_PKEY_get_raw_private_key)\s*\(',units[0].read_text())
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-staged-authority-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols=run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]);assert {x.split()[-1] for x in symbols.splitlines()}=={'imortal_receiver_staged_authority_v2_prepare','imortal_receiver_staged_authority_v2_check','imortal_receiver_staged_authority_v2_finish'}
  exe=tmp/'fixture';run(['/usr/bin/cc',*flags,'-fanalyzer',*map(str,units),'-pthread','-o',str(exe)])
  for repeat in range(2):
   for case in range(28):assert run([str(exe),str(case)])==''
 assert before==snapshot()
 report=dict(title='I_Mortal staged authority descriptor handoff verification',source_sha256=before,actual_unix_socket_scenario_runs=56,node_and_principal_lose_fd10_during_prepare=True,control_retains_cloexec_until_finish=True,channel_profile_rechecked_before_control_inheritance=True,alias_and_foreign_process_denials=True,queued_public_bytes_not_consumed=True,one_attempt_per_phase=True,non_consuming_pre_readiness_recheck_tested=True,strict_warnings_and_analyzer=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),new_boundary_no_message_or_key_or_shell_api=True,actual_writer_or_admission_authority_established=False,staged_receiver_group_integration=False,actual_root_staging=False,immutable_image_or_launcher_updated=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-staged-authority-20261103-r2';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
