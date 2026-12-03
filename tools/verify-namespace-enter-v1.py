"""I_Mortal disposable native namespace transition verification; not admission."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(args):
  p=subprocess.run(args,env=env,close_fds=True,capture_output=True,text=True,timeout=60);assert p.returncode==0 and not p.stderr,(args[-2:],p.returncode,p.stderr);return p.stdout
 modules=['receiver_namespace_enter_v1','receiver_namespace_bundle_v1','provider_staged_spawn','runtime_guard'];units=[BASE/(n+'.c') for n in modules];fixtures=[BASE/'tests/test_receiver_namespace_enter_v1.c',BASE/'tests/test_receiver_namespace_bundle_v1.c']
 names={Path(__file__).relative_to(ROOT).as_posix()}
 for unit in units+fixtures:
  deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
  for dep in deps:
   p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE) and p.suffix in ('.c','.h');names.add(p.relative_to(ROOT).as_posix())
 snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sorted(names)}
 before=snapshot();assert not re.search(r'\b(?:read|write|recv|send|system|popen|execve|execvp|getenv|setenv|printf|fprintf|EVP_PKEY_sign|EVP_PKEY_get_raw_private_key)\s*\(',units[0].read_text())
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-native-namespace-transition-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols=run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]);assert {x.split()[-1] for x in symbols.splitlines()}=={'imortal_receiver_namespace_enter_v1'}
  root=tmp/'fixture-root';root.mkdir()
  for index,fixture in enumerate(fixtures):
   exe=tmp/str(index);wraps=['-Wl,--wrap=setns','-Wl,--wrap=chroot'] if index==0 else []
   run(['/usr/bin/cc',*flags,'-fanalyzer',*map(str,units),str(fixture),*wraps,'-pthread','-o',str(exe)])
   for repeat in range(2):
    for case in range(23 if index==0 else 25):assert run([str(exe),str(case),str(root)])==''
 assert before==snapshot()
 report=dict(title='I_Mortal native namespace transition software verification',source_sha256=before,actual_transition_and_denial_scenarios=46,actual_namespace_bundle_regressions=50,successful_all_three_role_transitions_tested=True,actual_user_net_ipc_uts_mount_entry_and_root_change=True,current_pid_namespace_uid_gid_preserved_on_success=True,known_bounding_active_and_ambient_capabilities_zero_on_success=True,parent_death_signal_rearmed_and_checked=True,root_and_namespace_staging_descriptors_closed=True,all_18_supplied_staging_handles_consumed=True,control_fd10_cloexec_and_public_queue_preserved=True,root_alias_hidden_as_source_fd_denied=True,unknown_files_and_staging_aliases_denied=True,one_attempt_per_process=True,partial_transition_failure_exits_before_readiness=True,wrong_uid_mapping_and_missing_proc_root_denied=True,private_barrier_and_readiness_survive_transition=True,namespace_and_chroot_wrappers_forward_real_calls_except_two_fault_injections=True,strict_warnings_and_analyzer=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),independent_descriptor_issuer_accepted=False,native_factory_stage_adapter_connected=False,full_root_layout_image_sandbox_and_admission_accepted=False,immutable_image_or_launcher_updated=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-namespace-transition-20261103-r2';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
