#define _GNU_SOURCE
#include "receiver_peer_idle.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <openssl/evp.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
static int nonzero(const uint8_t bytes[32]){unsigned value=0;for(unsigned i=0;i<32;i++)value|=bytes[i];return value!=0;}
static int number(EVP_MD_CTX *ctx,uint64_t value){
 uint8_t bytes[8];for(unsigned i=0;i<8;i++)bytes[7-i]=(uint8_t)(value>>(i*8));
 return EVP_DigestUpdate(ctx,bytes,sizeof(bytes))==1;
}
static int inspect(int fd,struct stat *metadata,struct ucred *peer){
 int flags=fcntl(fd,F_GETFD),mode=fcntl(fd,F_GETFL),kind=0;
 socklen_t size=sizeof(kind),length=sizeof(*peer),address_size=sizeof(struct sockaddr_un);
 struct sockaddr_un address={0};
 if(flags<0||(flags&FD_CLOEXEC)||mode<0||(mode&O_ACCMODE)!=O_RDWR||fstat(fd,metadata)||!S_ISSOCK(metadata->st_mode)||
  getsockopt(fd,SOL_SOCKET,SO_TYPE,&kind,&size)||size!=sizeof(kind)||kind!=SOCK_STREAM||
  getsockname(fd,(struct sockaddr *)&address,&address_size)||address.sun_family!=AF_UNIX||
  getsockopt(fd,SOL_SOCKET,SO_PEERCRED,peer,&length)||length!=sizeof(*peer))return 0;
 /* Only a live idle stream is acceptable. EOF, errors and even one queued byte
  * deny; MSG_PEEK never consumes protocol data and no ancillary FDs are received.
  * This explicit no-pipelining contract avoids forbidden poll/getpeername. */
 unsigned char byte=0;errno=0;ssize_t got=recv(fd,&byte,1,MSG_PEEK|MSG_DONTWAIT);
 return got<0&&(errno==EAGAIN||errno==EWOULDBLOCK);
}
int imortal_receiver_peers_idle_check(const struct imortal_receiver_peers *input,uint8_t output[32]){
 if(!output)return 0;
 memset(output,0,32);if(!input)return 0;
 const struct imortal_receiver_peers profile=*input;const int inventory[]={3,4,5,6};
 if(geteuid()==0||getuid()!=geteuid()||getgid()!=getegid()||profile.version!=1||!nonzero(profile.workload)||!nonzero(profile.policy)||
  imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,4))return 0;
 for(unsigned i=0;i<2;i++){
  const struct imortal_receiver_peer *p=&profile.peers[i];
  if(p->role!=i+1||p->creator_pid<=0||p->creator_pid==getpid()||!p->creator_uid||!p->creator_gid||!nonzero(p->role_binding))return 0;
 }
 if(profile.peers[0].creator_pid==profile.peers[1].creator_pid||!memcmp(profile.peers[0].role_binding,profile.peers[1].role_binding,32))return 0;
 struct stat metadata[2];struct ucred credentials[2];
 for(unsigned i=0;i<2;i++){
  if(!inspect((int)i+5,&metadata[i],&credentials[i])||credentials[i].pid!=profile.peers[i].creator_pid||
    credentials[i].uid!=profile.peers[i].creator_uid||credentials[i].gid!=profile.peers[i].creator_gid)return 0;
 }
 if(metadata[0].st_dev==metadata[1].st_dev&&metadata[0].st_ino==metadata[1].st_ino)return 0;
 EVP_MD_CTX *ctx=EVP_MD_CTX_new();if(!ctx)return 0;
 static const char domain[]="imortal-receiver-kernel-peer-preflight-v1";
 int valid=EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1&&EVP_DigestUpdate(ctx,domain,sizeof(domain)-1)==1&&
  EVP_DigestUpdate(ctx,profile.workload,32)==1&&EVP_DigestUpdate(ctx,profile.policy,32)==1;
 for(unsigned i=0;valid&&i<2;i++){
  valid=number(ctx,i+1)&&number(ctx,(uint64_t)metadata[i].st_dev)&&number(ctx,(uint64_t)metadata[i].st_ino)&&
   number(ctx,(uint64_t)credentials[i].pid)&&number(ctx,(uint64_t)credentials[i].uid)&&number(ctx,(uint64_t)credentials[i].gid)&&
   EVP_DigestUpdate(ctx,profile.peers[i].role_binding,32)==1;
 }
 uint8_t digest[32];unsigned length=0;
 if(valid)valid=EVP_DigestFinal_ex(ctx,digest,&length)==1&&length==32;
 EVP_MD_CTX_free(ctx);
 for(unsigned i=0;valid&&i<2;i++){
  struct stat after;struct ucred peer;
  valid=inspect((int)i+5,&after,&peer)&&after.st_dev==metadata[i].st_dev&&after.st_ino==metadata[i].st_ino&&
   peer.pid==credentials[i].pid&&peer.uid==credentials[i].uid&&peer.gid==credentials[i].gid;
 }
 if(!valid)return 0;
 memcpy(output,digest,32);return 1;
}
