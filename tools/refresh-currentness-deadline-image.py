"""I_Mortal fixed currentness deadline image refresh; never qualification or deployment."""
import argparse,contextlib,importlib.util,io,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE='artifacts/I_Mortal-callback-deadline-runtime-image-20261105-review'
BASE_IMAGE='4d208e6f9a9fbb13db15443dfeab3190135f6ded733965b6541bf084bdd2a44f'
BASE_MANIFEST='a1a6a755094ec774772769248e233ed8ce02f488c16e37215f8e35d47e7147af'
AUTHORITY_REVIEW='artifacts/I_Mortal-currentness-image-20261106-review/archives/review.json'
AUTHORITY_REVIEW_SHA256='dfc375410e6c6f04b530aaaaa1a1b5c61cf4d98e9bedb2be4afcedee4900f94b'
AUTHORITY_ARCHIVE='artifacts/I_Mortal-currentness-image-20261106-review/archives/linux-amd64.review-only.a'
GO_PLAN='deployment/production-completion/I_Mortal-replay-go-rebuild.pending.json'
TARGET='build-inputs/go/linux-amd64-authority.review-only.a'
NATIVE='build-inputs/native/staged-replay-decision-v1-core.a'
MODULES=('staged_admission_claim_v1','staged_receipt_v1','staged_decision_v1','staged_replay_client_v1','staged_replay_decision_v1')
DRIFT=('components/provider-bridge-authority/control_host_approval.go','components/provider-bridge-authority/control_host_current_gate.go','components/provider-bridge-authority/control_host_replay_gate.go')
HELPERS={
 'tools/release-hardening/assemble_receiver_roots.py':'fcf58c0beea2f04e1265c624e7153537afcc0081b89dc9f98788cb10e990d2ce',
 'tools/release-hardening/assemble_replay_go_closure.py':'92d90e09e63a723da000f5c1fdd1e8e7e362729004073b50d7b14b4edb47d3db',
 'tools/verify-native-replay-isolation.py':'b66cec033f69c91467cc0ddedc124ee17fe4e0f4050eee8041e189d9cc2ec80a'}

def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def validate_drift(previous,current):
 """I_Mortal fixed source-change set; hashes are identities, not approval."""
 valid=lambda d:type(d) is dict and all(type(n) is str and type(h) is str and re.fullmatch('[0-9a-f]{64}',h) for n,h in d.items())
 if (not valid(previous) or not valid(current) or set(current)!=set(DRIFT)
     or not set(DRIFT)<=set(previous) or any(previous[n]==current[n] for n in DRIFT)):
  raise ValueError('EXACT_QUALIFIED_REPLAY_SOURCE_CHANGES_REQUIRED')
 return dict(current)

def validate_currentness_revision(previous,current):
 """Require the exact reviewed implementation delta; hashes grant no authority."""
 if type(previous) is not dict or type(current) is not dict:
  raise ValueError('SOURCE_HASH_MAPS_REQUIRED')
 valid=lambda d: 1<=len(d)<=2048 and all(type(n) is str and type(h) is str and re.fullmatch('[0-9a-f]{64}',h) for n,h in d.items())
 if not valid(previous) or not valid(current):raise ValueError('BOUNDED_SOURCE_HASH_MAPS_REQUIRED')
 if ({n for n in set(previous)&set(current) if previous[n]!=current[n]}!=set(DRIFT)
     or set(current)-set(previous)!=set()):
  raise ValueError('EXACT_CURRENTNESS_DEADLINE_SOURCE_REVISION_REQUIRED')
 return validate_drift(previous,{n:current[n] for n in DRIFT})

def fixture_environment(cache,home):
 """I_Mortal fixed offline compiler environment; no ambient credential input."""
 if not isinstance(cache,Path) or not isinstance(home,Path) or not cache.is_absolute() or not home.is_absolute():
  raise ValueError('ABSOLUTE_OPERATOR_CACHE_PATHS_REQUIRED')
 return {'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':str(home),
         'GOCACHE':str(cache),'GOMODCACHE':str(home/'go/pkg/mod'),
         'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local',
         'GOENV':'off','GOWORK':'off','GOFLAGS':'','CGO_ENABLED':'0'}

def build(relative):
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_BUILDER_REQUIRED')
 import hashlib
 for name,pin in HELPERS.items():
  if hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=pin:raise ValueError('PINNED_IMAGE_HELPER_REQUIRED')
 b=load('I_Mortal_native_image_helpers',ROOT/'tools/release-hardening/assemble_receiver_roots.py')
 output_policy=load('I_Mortal_native_output_policy',ROOT/'tools/release-hardening/assemble_replay_go_closure.py')
 output=output_policy.output_directory(relative);inputs={}
 def pin(name,expected=None):
  p=Path(name)
  if p.is_absolute() or '..' in p.parts or '\\' in name or ':' in name:raise ValueError('PUBLIC_RELATIVE_INPUT_REQUIRED')
  raw=b.read(ROOT/name);h=b.sha(raw)
  if expected is not None and h!=expected:raise ValueError('CURRENT_INPUT_HASH_MISMATCH')
  if name in inputs and inputs[name]!=h:raise ValueError('INPUT_CHANGED')
  inputs[name]=h;return raw
 def document(name,expected=None):return json.loads(pin(name,expected))
 def run(args):return subprocess.run(args,cwd=ROOT,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,close_fds=True,capture_output=True,check=True,timeout=300,umask=0o022)
 manifest=document(BASE+'/manifest.json',BASE_MANIFEST);image=pin(BASE+'/receiver-roots.squashfs',BASE_IMAGE)
 if (len(manifest['files'])!=1157 or manifest['production_entrypoint'] is not None
     or any(manifest[k] is not False for k in ('production_ready','live_signing_enabled','release_approved','full_identifier_obfuscation'))):
  raise ValueError('DISABLED_PINNED_NATIVE_BASE_REQUIRED')
 authority=document(AUTHORITY_REVIEW,AUTHORITY_REVIEW_SHA256);target=authority['targets']['linux-amd64']
 if authority['production_ready'] is not False or authority['live_signing_enabled'] is not False or not target['two_build_invocations_match']:
  raise ValueError('REVIEW_ONLY_AUTHORITY_ARCHIVE_REQUIRED')
 for name,item in target['first_party_files'].items():pin(name,item['sha256'])
 authority_bytes=pin(AUTHORITY_ARCHIVE,target['archive_sha256'])
 hardening=document('artifacts/I_Mortal-currentness-hardening-20261106/hardening-software.json')
 checks={row['check']:row for row in hardening['checks']}
 if (hardening['full_provider_suite_run'] is not False or hardening['private_key_or_signing_fixtures_run'] is not False
     or checks['staged-full-race'].get('tests_and_subtests')!=190
     or checks['provider-public-race'].get('tests_and_subtests')!=46
     or any(row.get('passed') is not True for row in checks.values())):
  raise ValueError('CURRENT_PUBLIC_HARDENING_RENEWAL_REQUIRED')
 for name in DRIFT:
  if hardening['source_sha256'].get(name)!=target['first_party_files'][name]['sha256']:
   raise ValueError('CURRENT_HARDENING_SOURCE_BINDING_REQUIRED')
 go_plan=document(GO_PLAN);go=document(go_plan['software_evidence']);go_manifest=document(go_plan['manifest'],go_plan['manifest_sha256'])
 pin(go_plan['candidate'],go_plan['image_sha256'])
 if (go_plan['selected_for_canonical_rollout'] is not False or go_plan['production_ready'] is not False
     or go['go_tests_and_subtests_per_run']!=190 or go['go_race_runs']!=2
     or go['two_full_readbacks_verified'] is not True or go['fresh_cache_compilations']!=2
     or go['production_service_executable_packaged'] is not False):
  raise ValueError('FRESH_DISABLED_GO_REPLAY_EVIDENCE_REQUIRED')
 qualified=validate_currentness_revision(manifest['input_sha256'],{n:item['sha256'] for n,item in target['first_party_files'].items()})
 validate_drift(manifest['input_sha256'],qualified)
 for name,expected in manifest['input_sha256'].items():pin(name,qualified.get(name,expected))
 for name,expected in qualified.items():pin(name,expected)
 for name in ('tools/refresh-currentness-deadline-image.py','tools/release-hardening/assemble_receiver_roots.py',
              'tools/release-hardening/assemble_replay_go_closure.py','tools/verify-native-replay-isolation.py'):
  pin(name)
 base=ROOT/'components/tee-secret-runtime'
 for module in MODULES:
  dependencies=run(['/usr/bin/cc','-I'+str(base),'-MM',str(base/(module+'.c'))]).stdout.decode().replace('\\\n',' ').split(':',1)[1].split()
  for name in dependencies:
   path=Path(name)
   if path.resolve()!=path or not path.is_relative_to(base) or path.suffix not in ('.c','.h'):raise ValueError('NATIVE_SOURCE_CLOSURE_REQUIRED')
   pin(path.relative_to(ROOT).as_posix())
 output.mkdir(mode=0o700)
 flags=['-I'+str(base),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(base)+'=/src']
 with tempfile.TemporaryDirectory(prefix='I_Mortal-native-companion-') as directory:
  tmp=Path(directory)
  # This dedicated operator process starts without credentials. Helpers inherit
  # only explicit offline compiler settings, never SDK/auth environment values.
  environment=fixture_environment(tmp/'go-cache',Path.home())
  if not Path(environment['GOMODCACHE']).is_dir():raise ValueError('EXISTING_OFFLINE_MODULE_CACHE_REQUIRED')
  os.environ.clear();os.environ.update(environment)
  old=tmp/'old.squashfs';old.write_bytes(image);unpacked=tmp/'old'
  run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(old)])
  b.tree(unpacked,manifest['files'],manifest['empty_directories'])
  archives=[]
  for repeat in range(2):
   work=tmp/str(repeat);work.mkdir();objects=[]
   for module in MODULES:
    obj=work/(module+'.o');run(['/usr/bin/cc',*flags,'-c',str(base/(module+'.c')),'-o',str(obj)]);objects.append(str(obj))
   archive=work/'replay.a';run(['/usr/bin/ar','rcsD',str(archive),*objects]);archives.append(b.read(archive))
  native=b.read(unpacked/NATIVE)
  if archives[0]!=archives[1] or archives[0]!=native:raise ValueError('UNCHANGED_NATIVE_ARCHIVE_REBUILD_MISMATCH')
  replacement=tmp/'authority.a';replacement.write_bytes(authority_bytes)
  entries={n:(unpacked/n,row['sha256']) for n,row in manifest['files'].items()};entries[TARGET]=(replacement,b.sha(authority_bytes))
  staged=tmp/'staged';rows=b.stage(entries,staged,manifest['empty_directories'])
  changed=[n for n in rows if rows[n]!=manifest['files'][n]]
  if changed!=[TARGET]:raise ValueError('EXACT_AUTHORITY_ARCHIVE_REPLACEMENT_REQUIRED')
  images=[output/'receiver-roots.squashfs',tmp/'second.squashfs']
  for path in images:run(['/usr/bin/mksquashfs',str(staged),str(path),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'])
  if b.read(images[0])!=b.read(images[1]):raise ValueError('REPRODUCIBLE_IMAGE_REQUIRED')
  transport=[]
  for repeat,path in enumerate(images):
   dest=tmp/('readback-'+str(repeat));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(path)])
   b.tree(dest,rows,manifest['empty_directories'])
   if b.read(dest/TARGET)!=authority_bytes or b.read(dest/NATIVE)!=native:raise ValueError('EXACT_ARCHIVE_READBACK_REQUIRED')
   # Public-only socket/nonce fixtures. Do NOT run the older composition tool,
   # which generates a software private signing key.
   tool=load('I_Mortal_native_transport_'+str(repeat),ROOT/'tools/verify-native-replay-isolation.py')
   folder=output/('readback-'+str(repeat)+'-public-transport')
   with contextlib.redirect_stdout(io.StringIO()):tool.main(packaged_archive=dest/NATIVE,output_directory=folder)
   report=document((folder/'review.json').relative_to(ROOT).as_posix())
   if report['packaged_archive_sha256']!=b.sha(native) or report['production_keys_accessed'] is not False:raise ValueError('PUBLIC_TRANSPORT_REVIEW_REQUIRED')
   for name,expected in report['source_sha256'].items():pin(name,expected)
   transport.append(report)
  for name,expected in inputs.items():b.pinned(ROOT/name,expected)
  roles=dict(manifest['required_roles']);roles['go_authority_build_archive']=dict(path=TARGET,sha256=b.sha(authority_bytes))
  updated=dict(manifest,files=rows,required_roles=roles,input_sha256=inputs)
  (output/'manifest.json').write_text(json.dumps(updated,indent=2)+'\n')
  review=dict(title='I_Mortal currentness deadline native image build-input candidate',files_verified=1157,unchanged_files_verified=1156,
   changed_files=changed,two_archives_identical=True,two_images_identical=True,two_full_readbacks_verified=True,
   native_archive_sha256=b.sha(native),go_authority_archive_sha256=b.sha(authority_bytes),
   image_sha256=b.sha(b.read(images[0])),manifest_sha256=b.sha(b.read(output/'manifest.json')),
   input_sha256=inputs,superseded_source_sha256={n:manifest['input_sha256'][n] for n in DRIFT},
   qualified_current_source_sha256=qualified,added_first_party_sources=[],full_transport_qualification_renewed=False,selected_for_canonical_rollout=False,installed=False,public_transport_cases=sum(t['actual_socket_cases'] for t in transport),
   public_persistent_reservations=sum(t['native_to_go_persistent_burn_runs'] for t in transport),
   software_private_signing_fixtures_run=False,positive_composition_acceptance_renewed=False,
   fixtures_packaged=False,production_entrypoint=None,production_launcher_linked=False,
   independent_toolchain_provenance_accepted=False,all_five_platforms_accepted=False,
   full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
  (output/'build-review.json').write_text(json.dumps(review,indent=2)+'\n')
  print(json.dumps({k:review[k] for k in ('files_verified','public_transport_cases','positive_composition_acceptance_renewed','production_ready')}))

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output-directory',required=True)
 build(parser.parse_args().output_directory)

