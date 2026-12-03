"""I_Mortal fixed staged receiver composition; explicit fixture/deployment limits."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(args):
  p=subprocess.run(args,env=env,close_fds=True,capture_output=True,text=True,timeout=90);assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr);return p.stdout
 modules=['receiver_staged_factory_v2','receiver_staged_guardian_v2','provider_staged_group','provider_staged_spawn','receiver_guardian_adapter','receiver_cgroup_binding','receiver_cgroup_observer','receiver_staged_authority_v2','control_authority_channel','runtime_guard','receiver_root_policy']
 units=[BASE/(n+'.c') for n in modules];fixture=BASE/'tests/test_receiver_staged_factory_v2.c'
 names={Path(__file__).relative_to(ROOT).as_posix()}
 for unit in units+[fixture]:
  deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
  for dep in deps:
   p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE) and p.suffix in ('.c','.h');names.add(p.relative_to(ROOT).as_posix())
 snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sorted(names)}
 before=snapshot();assert not re.search(r'\b(?:open|read|write|recv|send|system|popen|execve|getenv|setenv|printf|fprintf|EVP_PKEY_sign|EVP_PKEY_get_raw_private_key)\s*\(',units[0].read_text())
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-fixed-staged-factory-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols=run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]);assert {x.split()[-1] for x in symbols.splitlines()}=={'imortal_receiver_staged_factory_v2_run','imortal_receiver_staged_factory_v2_observe'}
  missing=tmp/'missing.c';missing.write_text('int main(void){return 0;}\nint imortal_receiver_sealed_node_v2(void *p){(void)p;return 0;}\nint imortal_receiver_sealed_principal_v2(void *p){(void)p;return 0;}\nint imortal_receiver_sealed_control_v2(void *p){(void)p;return 0;}\n')
  denied=subprocess.run(['/usr/bin/cc',*flags,*map(str,units),str(missing),'-o',str(tmp/'must-not-link')],env=env,close_fds=True,capture_output=True,text=True,timeout=90)
  assert denied.returncode and 'imortal_receiver_native_stage_v2' in denied.stderr and 'imortal_receiver_native_staged_admit_v2' in denied.stderr and not (tmp/'must-not-link').exists()
  for actual in (False,True):
   exe=tmp/('kernel-denial' if actual else 'fixture')
   wraps=['-Wl,--wrap=imortal_receiver_sealed_'+n+'_v2' for n in ('node','principal','control')]+['-Wl,--wrap=imortal_receiver_root_policy_check']
   run(['/usr/bin/cc',*flags,'-fanalyzer',*(['-DREAL_KERNEL'] if actual else []),*map(str,units),str(fixture),*wraps,*([] if actual else ['-Wl,--wrap=imortal_receiver_staged_guardian_v2_run']),'-o',str(exe)])
   for repeat in range(2):
    for case in ([26] if actual else list(range(26))+[27,28]):assert run([str(exe),str(case)])==''
 assert before==snapshot()
 report=dict(title='I_Mortal fixed staged receiver composition software verification',source_sha256=before,synthetic_adapter_real_pidfd_runs=56,actual_kernel_populated_group_denial_runs=2,fixed_role_entry_selection=True,fd10_prepare_before_readiness_and_finish_after_release=True,stage_channel_damage_denied_before_any_admission_or_entry=True,root_policy_failure_denied_before_any_admission_or_entry=True,public_plan_and_admission_argument_mutation_denied=True,both_mandatory_native_adapters_missing_link_denied=True,queued_public_bytes_preserved=True,strict_warnings_and_analyzer=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),positive_guardian_root_policy_and_sealed_entries_wrapped=True,production_stage_and_admission_adapters_provided=False,actual_root_namespace_staging_accepted=False,complete_real_three_role_loader_execution=False,immutable_image_or_launcher_updated=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-fixed-staged-factory-20261103-r3';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
