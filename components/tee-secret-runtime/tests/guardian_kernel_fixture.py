"""Privileged LOCAL TEST FIXTURE only; no production authority or network.

Creates one random root-owned cgroup per case; sealed test executable runs as
i_mortal outside it. Accepts only C/M/K from that exact process via SCM_CREDENTIALS.
Only verified direct children with matching received pidfds may be migrated.
Writes/cleanup are limited to the exact freshly created directory descriptor.
"""
import array,hashlib,json,os,re,signal,socket,stat,struct,sys,time,uuid
from pathlib import Path
ROOT=Path('/sys/fs/cgroup')
def write_at(fd,name,data):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    assert name in {'cgroup.procs','cgroup.kill','pids.max','memory.max','memory.swap.max'}
    opened=os.open(name,os.O_WRONLY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=fd)
    try:assert os.write(opened,data.encode())==len(data)
    finally:os.close(opened)
def read_at(fd,name):
    assert name in {'cgroup.procs','cgroup.events'}
    opened=os.open(name,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=fd)
    try:
        value=os.read(opened,4097);assert len(value)<=4096;return value.decode('ascii')
    finally:os.close(opened)
def empty(fd):return 'populated 0\n' in read_at(fd,'cgroup.events').split('frozen')[0]
def wait_empty(fd):
    deadline=time.monotonic()+3
    while not empty(fd) and time.monotonic()<deadline:time.sleep(.01)
    assert empty(fd)
def run_case(executable,scenario,user):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    import subprocess
    name='imortal-kernel-test-'+uuid.uuid4().hex
    assert re.fullmatch('imortal-kernel-test-[0-9a-f]{32}',name)
    rootfd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
    os.mkdir(name,0o755,dir_fd=rootfd)
    group=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=rootfd)
    identity=os.fstat(group);proc=None;nested=None;server=client=None
    observed=dict(scenario=scenario,membership_verified=False,descendant_nested_group_killed=False,stop_requests=0,cleaned=False)
    try:
        assert identity.st_uid==0 and not identity.st_mode&0o022
        write_at(group,'pids.max','16');write_at(group,'memory.max','67108864');write_at(group,'memory.swap.max','0')
        assert empty(group)
        server,client=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET|socket.SOCK_CLOEXEC)
        server.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);server.settimeout(6)
        def demote():os.setgroups([]);os.setgid(user.pw_gid);os.setuid(user.pw_uid)
        proc=subprocess.Popen(['/proc/self/fd/'+str(executable),str(scenario),str(group),str(client.fileno())],pass_fds=(executable,group,client.fileno()),preexec_fn=demote,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        client.close();client=None;membership=False;revoked=False
        while proc.poll() is None:
            data,anc,flags,_=server.recvmsg(128,socket.CMSG_SPACE(12)+socket.CMSG_SPACE(12),socket.MSG_CMSG_CLOEXEC)
            if not data:break
            received=[];credentials=[]
            try:
                assert not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC)
                for level,kind,value in anc:
                    assert level==socket.SOL_SOCKET
                    if kind==socket.SCM_CREDENTIALS:credentials.append(struct.unpack('3i',value))
                    elif kind==socket.SCM_RIGHTS:
                        rights=array.array('i');rights.frombytes(value);received.extend(rights)
                    else:raise ValueError('UNEXPECTED_TEST_ANCILLARY')
                assert credentials==[(proc.pid,user.pw_uid,user.pw_gid)]
                assert os.fstat(group).st_ino==identity.st_ino
                if data==b'C':assert not received;answer=not revoked
                elif data.startswith(b'M '):
                    assert not membership and len(received)==3
                    pids=[int(v) for v in data.decode('ascii').split()[1:]];assert len(pids)==3 and len(set(pids))==3
                    for pid,pidfd in zip(pids,received):
                        info=Path('/proc/self/fdinfo/'+str(pidfd)).read_text();assert '\nPid:\t'+str(pid)+'\n' in '\n'+info
                        status=Path('/proc/'+str(pid)+'/status').read_text()
                        assert '\nPPid:\t'+str(proc.pid)+'\n' in '\n'+status
                        assert '\nUid:\t'+('\t'.join([str(user.pw_uid)]*4))+'\n' in '\n'+status
                        write_at(group,'cgroup.procs',str(pid))
                    assert set(map(int,read_at(group,'cgroup.procs').split()))==set(pids)
                    membership=True;observed['membership_verified']=True;revoked=scenario==1;answer=True
                elif data==b'K':
                    assert not received and observed['stop_requests']==0 and membership
                    observed['stop_requests']+=1
                    if scenario!=1:
                        members=list(map(int,read_at(group,'cgroup.procs').split()))
                        # Direct children have already been reaped by lifecycle.
                        assert len(members)==1
                        os.mkdir('nested',0o755,dir_fd=group)
                        nested=os.open('nested',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=group)
                        write_at(nested,'cgroup.procs',str(members[0]))
                        assert not read_at(group,'cgroup.procs').strip() and not empty(group)
                    write_at(group,'cgroup.kill','1');wait_empty(group)
                    if nested is not None:assert empty(nested);observed['descendant_nested_group_killed']=True
                    answer=scenario!=2
                else:raise ValueError('UNKNOWN_TEST_OPERATION')
                server.send(b'1' if answer else b'0')
            finally:
                for fd in received:os.close(fd)
        assert proc.wait(timeout=5)==0 and observed['stop_requests']==1
    finally:
        # Never use a supplied path, recursive removal, or an unrelated cgroup.
        assert os.fstat(group).st_ino==identity.st_ino
        if not empty(group):write_at(group,'cgroup.kill','1');wait_empty(group)
        if proc is not None and proc.poll() is None:proc.kill();proc.wait(timeout=5)
        if server is not None:server.close()
        if client is not None:client.close()
        if nested is not None:os.close(nested);os.rmdir('nested',dir_fd=group)
        os.close(group)
        assert os.stat(name,dir_fd=rootfd,follow_symlinks=False).st_ino==identity.st_ino
        os.rmdir(name,dir_fd=rootfd);os.close(rootfd);observed['cleaned']=True
    return observed
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    import fcntl
    import pwd
    assert os.geteuid()==0 and len(sys.argv)==3
    source=Path(sys.argv[1]);expected=sys.argv[2];assert re.fullmatch('[0-9a-f]{64}',expected)
    fd=os.open(source,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=1048576
        data=b''
        while len(data)<=1048576:
            chunk=os.read(fd,65536)
            if not chunk:break
            data+=chunk
        assert len(data)==before.st_size and data.startswith(b'\x7fELF') and hashlib.sha256(data).hexdigest()==expected
        after=os.fstat(fd)
        stable=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        assert stable(after)==stable(before)
    finally:os.close(fd)
    executable=os.memfd_create('imortal-kernel-test',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        assert os.write(executable,data)==len(data)
        fcntl.fcntl(executable,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
        result=[run_case(executable,i,pwd.getpwnam('i_mortal')) for i in range(3)]
        print(json.dumps({'scope':'root-fixture-real-kernel-tests-not-production-guardian','cases':result,'production_ready':False,'live_signing_enabled':False}))
    finally:os.close(executable)
if __name__=='__main__':main()
