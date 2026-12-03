"""I_Mortal readonly native namespace-bundle validation; not descriptor issuance."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(args):
  p=subprocess.run(args,env=env,close_fds=True,capture_output=True,text=True,timeout=60);assert p.returncode==0 and not p.stderr,(p.returncode,p.stderr);return p.stdout
 units=[BASE/'receiver_namespace_bundle_v1.c',BASE/'tests/test_receiver_namespace_bundle_v1.c']
 names={Path(__file__).relative_to(ROOT).as_posix(),'deployment/production-completion/check_platform_completion.py','deployment/production-completion/test_platform_completion.py','components/tee-secret-runtime/I_Mortal-lifecycle-base.source-pins.json'}
 for unit in units:
  deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
  for dep in deps:
   p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE) and p.suffix in ('.c','.h');names.add(p.relative_to(ROOT).as_posix())
 snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sorted(names)}
 before=snapshot();bundle=json.loads((BASE/'I_Mortal-lifecycle-base.source-pins.json').read_text());assert bundle['protocol']=='imortal-source-pin-bundle-v1' and len(bundle['files'])==32
 for n,pin in bundle['files'].items():assert hashlib.sha256((ROOT/n).read_bytes()).hexdigest()==pin
 assert not re.search(r'\b(?:setns|unshare|mount|chroot|pivot_root|read|write|system|popen|execve|getenv|setenv|printf|fprintf|EVP_PKEY_sign|EVP_PKEY_get_raw_private_key)\s*\(',units[0].read_text())
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-namespace-bundle-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols=run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]);assert {x.split()[-1] for x in symbols.splitlines()}=={'imortal_receiver_namespace_bundle_v1_check'}
  root=tmp/'fixture-root';root.mkdir();exe=tmp/'fixture';run(['/usr/bin/cc',*flags,'-fanalyzer',*map(str,units),'-pthread','-o',str(exe)])
  for repeat in range(2):
   for case in range(25):assert run([str(exe),str(case),str(root)])==''
 assert before==snapshot()
 for n,pin in bundle['files'].items():assert hashlib.sha256((ROOT/n).read_bytes()).hexdigest()==pin
 report=dict(title='I_Mortal native namespace descriptor bundle verification',source_sha256=before,actual_private_namespace_fixture_runs=50,all_three_fixed_role_bundles_tested=True,readonly_root_and_namespace_types_checked=True,user_namespace_owner_and_direct_parent_checked=True,namespace_user_ownership_relationships_checked=True,current_pid_namespace_required=True,bad_flags_aliases_missing_files_and_pins_denied=True,nested_user_namespace_wrong_parent_denied=True,caller_descriptors_preserved=True,validator_performs_no_namespace_transition_or_mount=True,fixture_only_private_namespace_mounts_and_uid_gid_maps=True,strict_warnings_and_analyzer=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),all_original_32_source_pins_preserved_and_rechecked=True,source_bundle_depth=1,source_bundle_leaf_bound=32,total_source_leaves_per_platform_bound=64,independent_descriptor_issuer_accepted=False,production_stage_adapter_implemented=False,actual_full_root_transition_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-namespace-bundle-20261103';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
