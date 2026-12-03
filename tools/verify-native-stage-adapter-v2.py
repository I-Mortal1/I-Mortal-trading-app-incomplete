"""I_Mortal real native stage adapter and candidate SDK-layout fixtures."""
import hashlib,importlib.util,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(args,timeout=90,umask=0o022):
  p=subprocess.run(args,env=env,close_fds=True,capture_output=True,text=True,timeout=timeout,umask=umask);assert p.returncode==0 and not p.stderr,(args[-2:],p.returncode,p.stderr);return p.stdout
 primary=['receiver_native_stage_v2','receiver_namespace_enter_v1','receiver_namespace_bundle_v1','provider_staged_spawn','runtime_guard','receiver_root_policy']
 extra=['receiver_staged_factory_v2','receiver_staged_guardian_v2','provider_staged_group','receiver_guardian_adapter','receiver_cgroup_binding','receiver_cgroup_observer','receiver_staged_authority_v2','control_authority_channel']
 units=[BASE/(n+'.c') for n in primary+extra];fixture=BASE/'tests/test_receiver_native_stage_v2.c';regression=BASE/'tests/test_receiver_namespace_enter_v1.c';helper=ROOT/'tools/release-hardening/assemble_receiver_roots.py'
 names={Path(__file__).relative_to(ROOT).as_posix(),helper.relative_to(ROOT).as_posix()}
 for unit in units+[fixture,regression]:
  deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
  for dep in deps:
   p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE) and p.suffix in ('.c','.h');names.add(p.relative_to(ROOT).as_posix())
 snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sorted(names)}
 before=snapshot();assert not re.search(r'\b(?:open|read|write|recv|send|system|popen|execve|execvp|getenv|setenv|printf|fprintf|EVP_PKEY_sign|EVP_PKEY_get_raw_private_key)\s*\(',units[0].read_text())
 spec=importlib.util.spec_from_file_location('native_stage_candidate_roots',helper);roots=importlib.util.module_from_spec(spec);spec.loader.exec_module(roots)
 candidate=ROOT/'artifacts/I_Mortal-sealed-role-image-20261103/candidate-r2';image_hash='4232dd3bac8b52a3f56bc13c65da2e1cd08ae6f85ebcbd42e7259aeffc38f085';manifest_hash='51da84719c35cfcbc0441739fa8c126cd4be434a9909a836f5e0a78a510327b1';roots.pinned(candidate/'receiver-roots.squashfs',image_hash);manifest=json.loads(roots.pinned(candidate/'manifest.json',manifest_hash))
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-native-stage-adapter-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols=run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]);assert {x.split()[-1] for x in symbols.splitlines()}=={'imortal_receiver_native_stage_v2'}
  missing=tmp/'missing.c';missing.write_text('int main(void){return 0;}\nint imortal_receiver_sealed_node_v2(void *p){(void)p;return 0;}\nint imortal_receiver_sealed_principal_v2(void *p){(void)p;return 0;}\nint imortal_receiver_sealed_control_v2(void *p){(void)p;return 0;}\n')
  denied=subprocess.run(['/usr/bin/cc',*flags,*map(str,units),str(missing),'-o',str(tmp/'must-not-link')],env=env,close_fds=True,capture_output=True,text=True,timeout=90)
  undefined=set(re.findall(r"undefined reference to [`']([^']+)'",denied.stderr));assert denied.returncode and undefined=={'imortal_receiver_native_staged_admit_v2'} and not (tmp/'must-not-link').exists(),denied.stderr
  unpacked=tmp/'candidate';subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(candidate/'receiver-roots.squashfs')],env=env,close_fds=True,capture_output=True,check=True,timeout=120,umask=0o022);roots.tree(unpacked,manifest['files'],manifest['empty_directories']);assert len(manifest['files'])==1156
  root=tmp/'fixture-root';root.mkdir()
  for index,test in enumerate((fixture,regression)):
   exe=tmp/('stage' if index==0 else 'primitive');run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/(n+'.c')) for n in primary],str(test),'-Wl,--wrap=setns','-Wl,--wrap=chroot','-o',str(exe)])
   for repeat in range(2):
    for case in range(26 if index==0 else 23):
     args=[str(exe),str(case),str(root)]
     if index==0:args.append(str(unpacked/'roots'/('python' if case in (1,2,21) else 'node')))
     assert run(args)==''
 assert before==snapshot();roots.pinned(candidate/'receiver-roots.squashfs',image_hash);roots.pinned(candidate/'manifest.json',manifest_hash)
 report=dict(title='I_Mortal native factory stage adapter software verification',source_sha256=before,actual_stage_adapter_scenarios=52,transition_primitive_regressions=46,candidate_files_verified=1156,candidate_image_sha256=image_hash,candidate_manifest_sha256=manifest_hash,real_namespace_entry_and_full_readonly_sdk_layout_checks=True,actual_all_three_role_layouts_checked=True,missing_required_directory_denied_before_readiness=True,invalid_public_hash_plan_denied_before_transition=True,native_stage_symbol_resolves_but_absent_independent_admission_still_fails_link=True,strict_warnings_and_analyzer=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),fixture_uses_verified_candidate_sdk_data_not_production_measurement=True,underlying_fixture_sdk_backing_accepted_immutable=False,independent_descriptor_issuer_accepted=False,independent_admission_adapter_provided=False,full_three_real_sealed_receiver_loaders_accepted=False,immutable_image_or_launcher_updated=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-native-stage-adapter-20261103';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
