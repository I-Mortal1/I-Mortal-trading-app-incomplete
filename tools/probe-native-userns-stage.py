"""I_Mortal disposable native user-namespace staging feasibility probe."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=r'''
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static void put(const char *path,const char *text){int fd=open(path,O_WRONLY|O_CLOEXEC);assert(fd>=3&&write(fd,text,strlen(text))==(ssize_t)strlen(text));assert(!close(fd));}
static int caps_zero(void){struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};assert(!syscall(SYS_capget,&h,d));return !d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;}
int main(void){uid_t uid=getuid();gid_t gid=getgid();assert(uid&&gid&&caps_zero());assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));int pair[2],hold[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)&&!pipe2(hold,O_CLOEXEC));
 pid_t target=fork();assert(target>=0);if(!target){close(pair[0]);close(hold[1]);assert(!prctl(PR_SET_PDEATHSIG,SIGKILL));assert(!unshare(CLONE_NEWUSER));char map[80];int n=snprintf(map,sizeof(map),"%u %u 1\n",uid,uid);assert(n>0&&(unsigned)n<sizeof(map));put("/proc/self/uid_map",map);put("/proc/self/setgroups","deny\n");n=snprintf(map,sizeof(map),"%u %u 1\n",gid,gid);assert(n>0&&(unsigned)n<sizeof(map));put("/proc/self/gid_map",map);assert(getuid()==uid&&getgid()==gid);int ns=open("/proc/self/ns/user",O_RDONLY|O_CLOEXEC);assert(ns>=3);char byte='P';struct iovec io={&byte,1};union{struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(int))];} control={0};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};struct cmsghdr *c=CMSG_FIRSTHDR(&message);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(c),&ns,sizeof(ns));assert(sendmsg(pair[1],&message,MSG_NOSIGNAL)==1);close(ns);close(pair[1]);assert(read(hold[0],&byte,1)==0);close(hold[0]);_exit(0);}
 close(pair[1]);close(hold[0]);char byte=0;struct iovec io={&byte,1};union{struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(int))];} control={0};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};assert(recvmsg(pair[0],&message,MSG_CMSG_CLOEXEC)==1&&byte=='P'&&!(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)));struct cmsghdr *c=CMSG_FIRSTHDR(&message);assert(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(int)));int ns=-1;memcpy(&ns,CMSG_DATA(c),sizeof(ns));assert(ns>=3&&fcntl(ns,F_GETFD)==FD_CLOEXEC);close(pair[0]);
 pid_t entrant=fork();assert(entrant>=0);if(!entrant){close(hold[1]);assert(caps_zero()&&getuid()==uid);assert(!setns(ns,CLONE_NEWUSER));assert(getuid()==uid&&getgid()==gid&&!caps_zero());for(unsigned cap=0;cap<=CAP_LAST_CAP;cap++)assert(!prctl(PR_CAPBSET_DROP,cap,0,0,0));assert(!prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0));struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};assert(!syscall(SYS_capset,&h,d));assert(caps_zero()&&getuid()==uid&&getgid()==gid&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1);for(unsigned cap=0;cap<=CAP_LAST_CAP;cap++)assert(prctl(PR_CAPBSET_READ,cap,0,0,0)==0);close(ns);_exit(0);}
 int status;assert(waitpid(entrant,&status,0)==entrant&&WIFEXITED(status)&&WEXITSTATUS(status)==0);close(ns);close(hold[1]);assert(waitpid(target,&status,0)==target&&WIFEXITED(status)&&WEXITSTATUS(status)==0);assert(caps_zero()&&getuid()==uid&&getgid()==gid);return 0;
}
'''
def main():
 assert os.name=='posix' and os.geteuid()!=0
 source=Path(__file__).read_bytes();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 with tempfile.TemporaryDirectory(prefix='imortal-userns-stage-feasibility-') as directory:
  tmp=Path(directory);c=tmp/'probe.c';exe=tmp/'probe';c.write_text(SOURCE)
  subprocess.run(['/usr/bin/cc','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer',str(c),'-o',str(exe)],env=env,close_fds=True,check=True,capture_output=True,text=True,timeout=60)
  for repeat in range(2):
   result=subprocess.run([str(exe)],env=env,close_fds=True,capture_output=True,text=True,timeout=15)
   assert result.returncode==0 and not result.stdout and not result.stderr,(result.returncode,result.stderr)
 assert source==Path(__file__).read_bytes()
 report=dict(title='I_Mortal native user namespace staging feasibility',source_sha256={Path(__file__).relative_to(ROOT).as_posix():hashlib.sha256(source).hexdigest()},native_probe_sha256=hashlib.sha256(SOURCE.encode()).hexdigest(),actual_disposable_namespace_runs=2,initial_and_parent_final_capabilities_zero=True,namespace_join_under_no_new_privs=True,temporary_capabilities_confined_to_target_user_namespace=True,nonroot_uid_gid_preserved=True,all_known_bounding_and_active_capabilities_dropped_before_return=True,writes_limited_to_disposable_child_proc_uid_gid_maps=True,actual_mount_root_or_network_transition_tested=False,independent_namespace_descriptor_enrollment=False,production_root_stage_adapter_implemented=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-native-userns-feasibility-20261103';out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
