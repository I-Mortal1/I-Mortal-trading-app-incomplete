"""I_Mortal immutable replay BUILD INPUT candidate; no launcher or deployment."""
import contextlib,importlib.util,io,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
b=load('imortal_replay_image_base',Path(__file__).with_name('assemble_receiver_roots.py'))
custody=load('imortal_replay_custody',Path(__file__).with_name('native_key_custody.py'))
BASE='artifacts/I_Mortal-sealed-role-image-20261103/candidate-r2'
IMAGE='4232dd3bac8b52a3f56bc13c65da2e1cd08ae6f85ebcbd42e7259aeffc38f085'
MANIFEST='51da84719c35cfcbc0441739fa8c126cd4be434a9909a836f5e0a78a510327b1'
ARCHIVE='build-inputs/native/staged-replay-decision-v1-core.a'
MODULES=('staged_admission_claim_v1','staged_receipt_v1','staged_decision_v1','staged_replay_client_v1','staged_replay_decision_v1')
def build():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 assert os.name=='posix' and os.geteuid()!=0
 output=ROOT/'artifacts/I_Mortal-replay-build-input-image-20261103-r7';assert not output.exists()
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};inputs={};base=ROOT/'components/tee-secret-runtime'
 def pin(name,expected=None):
  assert not Path(name).is_absolute() and '..' not in Path(name).parts
  raw=b.read(ROOT/name);h=b.sha(raw);assert expected is None or expected==h;assert name not in inputs or inputs[name]==h;inputs[name]=h;return raw
 def run(args,cwd=None):return subprocess.run(args,cwd=cwd,env=env,close_fds=True,capture_output=True,check=True,timeout=300,umask=0o022, stdin=subprocess.DEVNULL)
 manifest=json.loads(pin(BASE+'/manifest.json',MANIFEST));image=pin(BASE+'/receiver-roots.squashfs',IMAGE)
 assert len(manifest['files'])==1156 and manifest['production_entrypoint'] is None and ARCHIVE not in manifest['files'] and all(manifest[k] is False for k in ['production_ready','live_signing_enabled','release_approved','full_identifier_obfuscation'])
 for n,h in manifest['input_sha256'].items():pin(n,h)
 for path in [Path(__file__),Path(__file__).with_name('assemble_receiver_roots.py'),Path(__file__).with_name('native_key_custody.py'),ROOT/'tools/verify-native-replay-isolation.py',ROOT/'tools/verify-replay-decision-isolation.py']:pin(path.relative_to(ROOT).as_posix())
 for n in MODULES:
  deps=run(['/usr/bin/cc','-I'+str(base),'-MM',str(base/(n+'.c'))]).stdout.decode().replace('\\\n',' ').split(':',1)[1].split()
  for dep in deps:
   path=Path(dep);assert path.resolve()==path and path.is_relative_to(base) and path.suffix in ('.c','.h');pin(path.relative_to(ROOT).as_posix())
 flags=['-I'+str(base),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(base)+'=/src']
 def inspect(raw):
  result=custody.inspect_bytes(raw);assert result['no_known_forbidden_symbols'] and not result['violations'];return result
 def members(path):assert run(['/usr/bin/ar','t',str(path)]).stdout.decode().splitlines()==[n+'.o' for n in MODULES]
 with tempfile.TemporaryDirectory(prefix='imortal-replay-image-') as directory:
  tmp=Path(directory);old=tmp/'base.squashfs';old.write_bytes(image);unpacked=tmp/'base';run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(old)]);b.tree(unpacked,manifest['files'],manifest['empty_directories'])
  archives=[]
  for i in range(2):
   work=tmp/str(i);work.mkdir();objects=[]
   for n in MODULES:
    obj=work/(n+'.o');run(['/usr/bin/cc',*flags,'-c',str(base/(n+'.c')),'-o',str(obj)]);objects.append(str(obj))
   archive=work/'staged-replay-decision-v1-core.a';run(['/usr/bin/ar','rcsD',str(archive),*objects]);members(archive);archives.append(archive)
  native=b.read(archives[0]);assert native==b.read(archives[1]);review=inspect(native)
  entries={n:(unpacked/n,row['sha256']) for n,row in manifest['files'].items()};assert b.add(entries,ARCHIVE,archives[0],b.sha(native));staged=tmp/'staged';rows=b.stage(entries,staged,manifest['empty_directories']);assert len(rows)==1157 and all(rows[n]==row for n,row in manifest['files'].items())
  for n,h in inputs.items():b.pinned(ROOT/n,h)
  output.mkdir(mode=0o700)
  command=['/usr/bin/mksquashfs',str(staged),str(output/'receiver-roots.squashfs'),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'];run(command);command[2]=str(tmp/'second.squashfs');run(command);raw=b.read(output/'receiver-roots.squashfs');assert raw==b.read(tmp/'second.squashfs')
  tests=[]
  for i,path in enumerate([output/'receiver-roots.squashfs',tmp/'second.squashfs']):
   dest=tmp/('readback-'+str(i));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(path)]);b.tree(dest,rows,manifest['empty_directories']);archive=dest/ARCHIVE;members(archive);assert b.read(archive)==native and inspect(b.read(archive))==review
   for tool,kind in [('verify-native-replay-isolation.py','native'),('verify-replay-decision-isolation.py','composition')]:
    folder=output/('readback-'+str(i)+'-'+kind);module=load('imortal_packaged_'+str(i)+kind,ROOT/'tools'/tool)
    with contextlib.redirect_stdout(io.StringIO()):module.main(packaged_archive=archive,output_directory=folder)
    report=json.loads((folder/'review.json').read_text());assert report['packaged_archive_sha256']==b.sha(native) and not report['production_ready'] and not report['live_signing_enabled'];tests.append(report)
    for n,h in report['source_sha256'].items():pin(n,h)
  for n,h in inputs.items():b.pinned(ROOT/n,h)
  updated=dict(manifest);updated['files']=rows;updated['input_sha256']=dict(manifest['input_sha256'],**inputs);updated['required_roles']=dict(manifest['required_roles'],native_staged_replay_build_archive={'path':ARCHIVE,'sha256':b.sha(native)});(output/'manifest.json').write_text(json.dumps(updated,indent=2)+'\n')
  report=dict(title='I_Mortal immutable staged replay build input candidate',scope='immutable-build-input-not-production-runtime',files_verified=1157,old_files_preserved=1156,new_files=1,exact_production_archive_modules=list(MODULES),two_archives_identical=True,two_images_identical=True,two_full_readbacks_verified=True,packaged_socket_cases=sum(t.get('actual_socket_cases',0) for t in tests),packaged_native_composition_cases=sum(t.get('native_cases',0) for t in tests),packaged_persistent_burns=sum(t.get('persistent_burns',t.get('native_to_go_persistent_burn_runs',0)) for t in tests),packaged_go_race_runs=sum(t.get('go_race_runs',0) for t in tests),native_custody_check=review,native_archive_sha256=b.sha(native),image_sha256=b.sha(raw),manifest_sha256=b.sha(b.read(output/'manifest.json')),input_sha256=inputs,fixtures_or_operator_tools_added_to_image=False,go_service_runtime_packaged=False,production_launcher_linked=False,independent_deployment_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
  (output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='input_sha256'}))
if __name__=='__main__':build()
