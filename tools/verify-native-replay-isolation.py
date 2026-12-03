"""I_Mortal fixed-descriptor native replay client verification; operator fixtures only."""
import array,errno,fcntl,hashlib,json,os,re,socket,struct,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime';STORE=ROOT/'components/staged-replay-store'
def main(packaged_archive=None,output_directory=None):
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 assert os.name=='posix' and os.geteuid()!=0
 try:fcntl.fcntl(12,fcntl.F_GETFD)
 except OSError as e:assert e.errno==errno.EBADF
 else:raise AssertionError('operator runner FD12 already occupied')
 reserved=os.open('/dev/null',os.O_RDONLY|os.O_CLOEXEC);os.dup2(reserved,12,inheritable=False)
 env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',TMPDIR='/var/tmp')
 def run(args,cwd=None):
  p=subprocess.run(args,cwd=cwd,env=env,close_fds=True,text=True,capture_output=True,timeout=120);assert p.returncode==0 and not p.stderr,(p.returncode,p.stderr,p.stdout[-2500:]);return p.stdout
 units=[BASE/'staged_replay_client_v1.c',BASE/'tests/test_staged_replay_client_v1.c'];files={Path(__file__)}|set(STORE.glob('*.go'))|{STORE/'go.mod',STORE/'go.sum',STORE/'testdata/native-server/main.go'}
 for unit in units:
  for name in run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace('\\\n',' ').split(':',1)[1].split():
   p=Path(os.path.abspath(name));assert p.resolve()==p and p.is_relative_to(BASE);files.add(p)
 snapshot=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}
 package_pin=None
 if packaged_archive is not None:
  packaged_archive=Path(packaged_archive);assert packaged_archive.is_absolute() and packaged_archive.resolve()==packaged_archive and packaged_archive.is_file() and packaged_archive.stat().st_nlink==1
  raw=packaged_archive.read_bytes();assert raw.startswith(b'!<arch>\n');package_pin=hashlib.sha256(raw).hexdigest()
 before=snapshot();flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 cases=['success','bad-writer','bad-creator','bad-inode','bad-timeout','zero-scope','zero-key','zero-digest','no-cloexec','blocking','no-nnp','rng-fail','rng-short','rng-zero','hash-fail','bad-magic','bad-hash','bad-status','reserved','short','long','rights','rights-truncated','pipeline','no-passcred','stream','prequeued','timeout','second-thread','socket-alias']
 with tempfile.TemporaryDirectory(prefix='imortal-replay-client-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  defined={x.split()[-1] for x in run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]).splitlines()};assert defined=={'imortal_staged_replay_client_v1_burn'}
  imports={x.split()[-1] for x in run(['/usr/bin/nm','-u',str(tmp/'0.o')]).splitlines()};assert imports<={'SHA256','__stack_chk_fail','clock_gettime','close','fcntl','fstat','getegid','geteuid','getgid','getpeername','getpid','getsockopt','getrandom','getuid','memcmp','opendir','closedir','readdir','dirfd','fstatfs','strtoul','__isoc23_strtoul','__errno_location','poll','prctl','recvmsg','send','syscall'},imports
  exe=tmp/'client';link_inputs=list(map(str,units)) if packaged_archive is None else [str(units[-1]),'-Wl,--whole-archive',str(packaged_archive),'-Wl,--no-whole-archive'];run(['/usr/bin/cc',*flags,*link_inputs,'-Wl,--wrap=getrandom','-Wl,--wrap=SHA256','-pthread','-lcrypto','-o',str(exe)])
  server=tmp/'server';run(['/usr/bin/gofmt',str(STORE/'testdata/native-server/main.go')]);assert snapshot()==before,'fixture inputs changed before verification'
  run(['/usr/bin/go','build','-trimpath','-o',str(server),'./testdata/native-server'],STORE)
  challenges=set();runs=0
  for repeat in range(2):
   for mode in cases:
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM if mode=='stream' else socket.SOCK_SEQPACKET);a.settimeout(.55);b.setblocking(False);b.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,mode!='no-passcred')
    try:
     if mode=='prequeued':a.send(b'x'*48)
     os.dup2(b.fileno(),12,inheritable=True)
     p=subprocess.Popen([str(exe),mode,str(os.getpid()),str(os.getpid())],pass_fds=(12,),close_fds=True,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);os.dup2(reserved,12,inheritable=False)
     try:request=a.recv(145)
     except socket.timeout:request=None
     if mode in ('second-thread','socket-alias'):assert request is None,mode
     if request:
      assert len(request)==144 and request[:8]==b'IMBR0001' and request[8:40]==bytes([1])+bytes(31) and request[40:72]==bytes([2])+bytes(31) and request[72:104]==bytes([3])+bytes(31) and struct.unpack('>Q',request[104:112])==(1004,) and any(request[112:])
      assert request[112:] not in challenges;challenges.add(request[112:]);response=bytearray(b'IMBA0001'+hashlib.sha256(request).digest()+struct.pack('>II',1,0));anc=[]
      if mode=='bad-magic':response[0]^=1
      if mode=='bad-hash':response[8]^=1
      if mode=='bad-status':response[43]=2
      if mode=='reserved':response[47]=1
      if mode=='short':response=response[:-1]
      if mode=='long':response+=b'x'
      if mode in ('rights','rights-truncated'):anc=[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[a.fileno()]*(32 if mode=='rights-truncated' else 1)))]
      if mode!='timeout':
       a.sendmsg([response],anc)
       if mode=='pipeline':a.send(response)
     out,err=p.communicate(timeout=3);assert p.returncode==0 and not err and json.loads(out)['passed'],(mode,p.returncode,err,out);runs+=1
    finally:a.close();b.close()
   with tempfile.TemporaryDirectory(prefix='imortal-native-replay-disk-',dir='/var/tmp') as disk:
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);a.setblocking(False);b.setblocking(False);a.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);b.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
    try:
     service=subprocess.Popen([str(server),str(a.fileno()),disk],pass_fds=(a.fileno(),),close_fds=True,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
     os.dup2(b.fileno(),12,inheritable=True);client=subprocess.Popen([str(exe),'success',str(os.getpid()),str(service.pid)],pass_fds=(12,),close_fds=True,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);os.dup2(reserved,12,inheritable=False)
     service.stdin.write(str(client.pid)+'\n');service.stdin.flush();out,err=client.communicate(timeout=4);assert client.returncode==0 and not err and json.loads(out)['passed'],(err,out)
     out,err=service.communicate(timeout=4);assert service.returncode==0 and not err and json.loads(out)['passed'],(err,out)
     record=(Path(disk)/(bytes([2])+bytes(31)).hex()).read_bytes();assert len(record)==104 and record[:8]==b'IMSB0001';runs+=1
    finally:a.close();b.close()
 os.close(12);os.close(reserved)
 assert snapshot()==before
 if packaged_archive is not None:assert hashlib.sha256(packaged_archive.read_bytes()).hexdigest()==package_pin
 report=dict(packaged_archive_sha256=package_pin,title='I_Mortal native replay client isolation verification',source_sha256=before,actual_socket_cases=runs,malformed_fixture_cases_per_run=len(cases),native_to_go_persistent_burn_runs=2,attempt_challenges_unique=True,unexpected_rights_closed_and_descriptor_inventory_preserved=True,retry_denied_in_every_case=True,strict_warnings_and_analyzer=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),production_imports=sorted(imports),native_client_implemented=True,actual_live_second_thread_denied_before_request=True,socket_alias_denied_without_closing_caller_handles=True,native_factory_integration_accepted=False,independent_channel_enrollment_accepted=False,independent_replicated_store_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_keys_accessed=False,production_ready=False,live_signing_enabled=False)
 out=Path(output_directory) if output_directory is not None else ROOT/'artifacts/I_Mortal-native-replay-isolation-20261103-r2';assert out.is_absolute() and out.resolve()==out and out.is_relative_to(ROOT/'artifacts');out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()

