"""I_Mortal Go replay dependency BUILD INPUT image; never an executable service."""
import argparse,ctypes,importlib.util,json,os,re,socket,struct,subprocess,tempfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[2];STORE=ROOT/'components/staged-replay-store';NATIVE=ROOT/'components/tee-secret-runtime'
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
b=load('imortal_go_replay_base',Path(__file__).with_name('assemble_receiver_roots.py'))
def output_directory(relative):
 """I_Mortal operator output: one fresh direct artifact child, never overwrite."""
 if type(relative) is not str or '\\' in relative or ':' in relative:
  raise ValueError('FRESH_DIRECT_ARTIFACT_DIRECTORY_REQUIRED')
 parts=PurePosixPath(relative)
 if (str(parts)!=relative or len(parts.parts)!=2 or parts.parts[0]!='artifacts'
     or not re.fullmatch(r'I_Mortal-[A-Za-z0-9_-]{1,100}',parts.parts[1])):
  raise ValueError('FRESH_DIRECT_ARTIFACT_DIRECTORY_REQUIRED')
 parent=ROOT/'artifacts';output=ROOT/relative
 if not parent.is_dir() or parent.resolve()!=parent or output.exists() or output.is_symlink():
  raise ValueError('FRESH_DIRECT_ARTIFACT_DIRECTORY_REQUIRED')
 return output

def build(output_relative='artifacts/I_Mortal-replay-go-closure-20261103-r12'):
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 assert os.name=='posix' and os.geteuid()!=0
 output=output_directory(output_relative)
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':str(Path.home()),'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','CGO_ENABLED':'0','GOOS':'linux','GOARCH':'amd64','GOAMD64':'v1','GOEXPERIMENT':'','GOENV':'off','GOWORK':'off','GOFLAGS':''}
 def run(args,cwd=STORE,extra=None):return subprocess.run(args,cwd=cwd,env=dict(env,**(extra or {})),stdin=subprocess.DEVNULL,close_fds=True,text=True,capture_output=True,check=True,timeout=300,umask=0o022).stdout
 inputs={};external={};external_paths={}
 def pin(path):
  path=Path(path).resolve();raw=b.read(path);h=b.sha(raw)
  if path.is_relative_to(ROOT):name=path.relative_to(ROOT).as_posix();target=inputs
  elif path.is_relative_to(source_root):name='toolchain/src/'+path.relative_to(source_root).as_posix();target=external
  elif path.is_relative_to(include_root):name='toolchain/pkg/include/'+path.relative_to(include_root).as_posix();target=external
  elif path.is_relative_to(goroot):name='toolchain/'+path.relative_to(goroot).as_posix();target=external
  else:assert path.is_relative_to(module_cache);name='module-cache/'+path.relative_to(module_cache).as_posix();target=external
  assert name not in target or target[name]==h;target[name]=h
  if target is external:external_paths[name]=path
  return raw
 goroot=Path(run(['/usr/bin/go','env','GOROOT']).strip()).resolve();module_cache=Path(run(['/usr/bin/go','env','GOMODCACHE']).strip()).resolve();source_root=(goroot/'src').resolve();include_root=(goroot/'pkg/include').resolve();version=run(['/usr/bin/go','version']).strip();assert version=='go version go1.26.8 linux/amd64'
 for path in [Path(__file__),Path(__file__).with_name('assemble_receiver_roots.py'),Path(__file__).with_name('replay_closure_fixture.go'),Path(__file__).with_name('replay_bootstrap_fixture.go'),STORE/'go.mod',STORE/'go.sum',*STORE.glob('*.go')]:pin(path)
 for path in [Path('/usr/bin/go').resolve(),*(goroot/'pkg/tool/linux_amd64'/n for n in ['compile','asm','link','vet']),*(goroot/'pkg/include').glob('*.h')]:pin(path)
 assert run(['/usr/bin/go','mod','verify']).strip()=='all modules verified'
 def decode(text):
  decoder=json.JSONDecoder();values=[]
  while text.strip():value,end=decoder.raw_decode(text.lstrip());values.append(value);text=text.lstrip()[end:]
  assert 1<=len(values)<=256;return values
 with tempfile.TemporaryDirectory(prefix='imortal-go-closure-') as directory:
  tmp=Path(directory);closures=[];rows_by_pass=[]
  for repeat in range(2):
   cache=tmp/('cache-'+str(repeat));cache.mkdir();packages=decode(run(['/usr/bin/go','list','-deps','-export','-json','-trimpath','-mod=readonly','.'],extra={'GOCACHE':str(cache)}));closure={};metadata={}
   for package in packages:
    name=package['ImportPath'];assert not package.get('Error') and not package.get('Incomplete') and not package.get('ForTest')
    module=package.get('Module');assert not module or not module.get('Replace');assert package.get('Standard') is True or module and (module['Path']=='imortal.local/staged-replay-store' or module['Path']=='golang.org/x/sys' and module['Version']=='v0.49.0')
    directory=Path(package['Dir']).resolve();assert directory.is_relative_to(STORE) or directory.is_relative_to(source_root) or directory.is_relative_to(module_cache/'golang.org/x/sys@v0.49.0')
    for field in ['GoFiles','CgoFiles','CFiles','HFiles','SFiles','SysoFiles','EmbedFiles']:
     assert field!='CgoFiles' or not package.get(field)
     for source in package.get(field,[]):
      p=directory/source;assert p.resolve().is_relative_to(directory);pin(p)
    if name=='unsafe':assert not package.get('Export');continue
    path=Path(package['Export']);assert path.resolve()==path and path.is_relative_to(cache);raw=b.read(path);assert raw.startswith(b'!<arch>\n');closure[name]=(path,b.sha(raw))
    metadata[name]=dict(sha256=b.sha(raw),imports=sorted(package.get('Imports',[])),standard=package.get('Standard') is True)
   assert 'imortal.local/staged-replay-store' in closure and 'golang.org/x/sys/unix' in closure
   assert all(imported in closure or imported=='unsafe' for row in metadata.values() for imported in row['imports'])
   closures.append(closure);rows_by_pass.append(metadata)
  assert rows_by_pass[0]==rows_by_pass[1]
  entries={}
  for name,(path,h) in closures[0].items():b.add(entries,'build-inputs/go/linux-amd64/'+name+'.a',path,h)
  staged=tmp/'staged';rows=b.stage(entries,staged,());output.mkdir(mode=0o700)
  command=['/usr/bin/mksquashfs',str(staged),str(output/'service-build-inputs.squashfs'),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'];run(command,cwd=ROOT);command[2]=str(tmp/'second.squashfs');run(command,cwd=ROOT);image=b.read(output/'service-build-inputs.squashfs');assert image==b.read(tmp/'second.squashfs')
  # Operator native fixture only; never added to the dependency image.
  client=tmp/'client';run(['/usr/bin/cc','-I'+str(NATIVE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer',str(NATIVE/'staged_replay_client_v1.c'),str(NATIVE/'tests/test_staged_replay_client_v1.c'),'-Wl,--wrap=getrandom','-Wl,--wrap=SHA256','-pthread','-lcrypto','-o',str(client)])
  for name in ['staged_replay_client_v1.c','staged_replay_client_v1.h','staged_decision_v1.h','staged_receipt_v1.h','staged_admission_claim_v1.h','receiver_sealed_entry_v2.h','receiver_root_policy.h','control_authority_channel.h','tests/test_staged_replay_client_v1.c']:pin(NATIVE/name)
  native_runs=0;bootstrap_runs=0
  for repeat,imagepath in enumerate([output/'service-build-inputs.squashfs',tmp/'second.squashfs']):
   dest=tmp/('readback-'+str(repeat));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(imagepath)],cwd=ROOT);b.tree(dest,rows,())
   config=tmp/('importcfg-'+str(repeat));config.write_text(''.join('packagefile '+name+'='+str(dest/'build-inputs/go/linux-amd64'/Path(name+'.a'))+'\n' for name in sorted(closures[0])))
   obj=tmp/('main-'+str(repeat)+'.o');server=tmp/('server-'+str(repeat));run(['/usr/bin/go','tool','compile','-p','main','-importcfg',str(config),'-trimpath',str(ROOT),'-o',str(obj),str(Path(__file__).with_name('replay_closure_fixture.go'))]);run(['/usr/bin/go','tool','link','-importcfg',str(config),'-o',str(server),str(obj)])
   bootstrap_obj=tmp/('bootstrap-'+str(repeat)+'.o');bootstrap_exe=tmp/('bootstrap-'+str(repeat));run(['/usr/bin/go','tool','compile','-p','main','-importcfg',str(config),'-trimpath',str(ROOT),'-o',str(bootstrap_obj),str(Path(__file__).with_name('replay_bootstrap_fixture.go'))]);run(['/usr/bin/go','tool','link','-importcfg',str(config),'-o',str(bootstrap_exe),str(bootstrap_obj)])
   # Reserve FD12 before any subprocess pipes are allocated.
   import errno,fcntl
   try:fcntl.fcntl(12,fcntl.F_GETFD)
   except OSError as e:assert e.errno==errno.EBADF
   else:raise AssertionError('fixture FD12 occupied')
   for fixed in (4,5):
    try:fcntl.fcntl(fixed,fcntl.F_GETFD)
    except OSError as e:assert e.errno==errno.EBADF
    else:raise AssertionError('fixture fixed descriptor occupied')
   opened=os.open('/dev/null',os.O_RDONLY|os.O_CLOEXEC);reserved=fcntl.fcntl(opened,fcntl.F_DUPFD_CLOEXEC,128);os.close(opened);os.dup2(reserved,12,inheritable=False);os.dup2(reserved,5,inheritable=False);os.dup2(reserved,4,inheritable=False)
   try:
    for _ in range(2):
     with tempfile.TemporaryDirectory(prefix='imortal-go-closure-disk-',dir='/var/tmp') as disk:
      a,c=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);a.setblocking(False);c.setblocking(False);a.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);c.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
      try:
       directory_fd=os.open(disk,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);os.dup2(directory_fd,5,inheritable=True);os.close(directory_fd)
       os.dup2(a.fileno(),4,inheritable=True);service=subprocess.Popen([str(server),'4'],pass_fds=(4,5),close_fds=True,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);os.dup2(reserved,4,inheritable=False);os.dup2(reserved,5,inheritable=False);os.dup2(c.fileno(),12,inheritable=True);caller=subprocess.Popen([str(client),'success',str(os.getpid()),str(service.pid)],pass_fds=(12,),close_fds=True,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);os.dup2(reserved,12,inheritable=False);service.stdin.write(str(caller.pid)+'\n');service.stdin.flush();out,err=caller.communicate(timeout=5);assert caller.returncode==0 and not err and json.loads(out)['passed'],(err,out);out,err=service.communicate(timeout=5);assert service.returncode==0 and not err and json.loads(out)['passed'],(err,out);record=(Path(disk)/(bytes([2])+bytes(31)).hex()).read_bytes();assert len(record)==104 and record[:8]==b'IMSB0001';native_runs+=1
      finally:a.close();c.close()
    # Linux F_ADD_SEALS=1033, F_GET_SEALS=1034, data seals=15 and F_SEAL_EXEC=32.
    try:original_flags=fcntl.fcntl(3,fcntl.F_GETFD);backup=fcntl.fcntl(3,fcntl.F_DUPFD_CLOEXEC,128)
    except OSError as e:assert e.errno==errno.EBADF;backup=None;original_flags=None
    os.dup2(reserved,3,inheritable=False);libc=ctypes.CDLL(None,use_errno=True);create=libc.memfd_create;create.argtypes=[ctypes.c_char_p,ctypes.c_uint];create.restype=ctypes.c_int;memfd=create(b'imortal-public-bootstrap-package-fixture',11);assert memfd>=0,'kernel fixture memfd creation failed'
    try:
     raw=bytearray(208);raw[:8]=b'IMBC0001';struct.pack_into('>QQQQQ',raw,8,8,1000,1005,7,9);struct.pack_into('>6I',raw,48,os.getpid(),os.getuid(),os.getgid(),os.getpid(),os.getuid(),os.getgid());raw[72]=1;struct.pack_into('>QQII',raw,104,1,2,os.getuid(),os.getgid());raw[128]=2;raw[160]=3;assert os.write(memfd,raw)==208;os.fchmod(memfd,0o400);fcntl.fcntl(memfd,1033,15);assert fcntl.fcntl(memfd,1034)==47;readonly=os.open('/proc/self/fd/'+str(memfd),os.O_RDONLY|os.O_CLOEXEC)
     try:
      os.dup2(readonly,3,inheritable=True);process=subprocess.run([str(bootstrap_exe),b.sha(raw)],env=env,close_fds=True,pass_fds=(3,),stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=5);assert process.returncode==0 and not process.stderr and json.loads(process.stdout)['passed'],(process.stderr,process.stdout);bootstrap_runs+=1
     finally:os.close(readonly)
    finally:
     os.close(memfd)
     if backup is None:os.close(3)
     else:os.dup2(backup,3,inheritable=not bool(original_flags&fcntl.FD_CLOEXEC));os.close(backup)
   finally:os.close(4);os.close(5);os.close(12);os.close(reserved)
  logs=[]
  for i in range(2):
   log=run(['/usr/bin/go','test','-race','-count=1','-json','./...'],extra={'CGO_ENABLED':'1'});events=[json.loads(x) for x in log.splitlines()];assert not any(e.get('Action')in('skip','fail','build-fail') for e in events);logs.append(log)
  assert (goroot/'src').resolve()==source_root and (goroot/'pkg/include').resolve()==include_root
  for name,h in inputs.items():assert b.sha(b.read(ROOT/name))==h
  for name,h in external.items():assert b.sha(b.read(external_paths[name]))==h
  manifest=dict(title='I_Mortal Go replay library build input manifest',protocol='imortal-staged-replay-go-build-input-v1',target='linux-amd64-v1-cgo0',files=rows,empty_directories=[],packages=rows_by_pass[0],compiler_intrinsics=['unsafe'],input_sha256=inputs,external_source_and_toolchain_sha256=external,production_entrypoint=None,production_ready=False,live_signing_enabled=False,full_identifier_obfuscation=False);(output/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
  for i,log in enumerate(logs):(output/('race-'+str(i+1)+'.jsonl')).write_text(log)
  report=dict(title='I_Mortal immutable Go replay dependency build inputs',package_archives=len(rows),fresh_cache_compilations=2,all_dependency_archives_reproducible=True,two_images_identical=True,two_full_readbacks_verified=True,native_to_extracted_go_closure_burn_runs=native_runs,fixture_link_uses_extracted_importcfg_only=True,extracted_fd5_constructor_exercised=True,extracted_fixed_fd4_fd5_preparation_runs=native_runs,extracted_sealed_bootstrap_load_runs=bootstrap_runs,fixture_receives_directory_only_by_inherited_fd=True,go_module_verify_passed=True,downloads_enabled=False,ambient_go_environment_disabled=True,workspace_overrides_disabled=True,cgo_disabled_in_packaged_archives=True,go_version=version,go_race_runs=2,go_tests_and_subtests_per_run=sum(e.get('Action')=='pass' and 'Test'in e for e in events),image_sha256=b.sha(image),manifest_sha256=b.sha(b.read(output/'manifest.json')),first_party_archive_sha256=closures[0]['imortal.local/staged-replay-store'][1],input_sha256=inputs,go_dependency_archives_packaged=True,production_service_executable_packaged=False,operator_fixtures_packaged=False,production_private_keys_accessed=False,independent_toolchain_provenance_accepted=False,independent_service_deployment_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False);(output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='input_sha256'}))
if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--output-directory',required=True,help='Fresh direct artifacts/I_Mortal-* directory; no overwrite.')
 build(parser.parse_args().output_directory)

