#define _GNU_SOURCE
#include "staged_replay_client_v1.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>
struct context {unsigned clocks,trusts,mode;struct imortal_staged_replay_client_pin_v1 *original_pin;struct imortal_staged_decision_profile_v1 *original_profile;struct imortal_staged_admission_claim_v1 *original_claim;uint8_t *original_receipt;uint8_t expected[32];};
static int clock_port(uint64_t *out,void *v){struct context *c=v;c->clocks++;*out=1002;if(c->mode==1)return 0;if(c->mode==4&&c->clocks>2)*out=1004;return 1;}
static int current_port(struct imortal_staged_decision_profile_v1 p,const uint8_t digest[32],void *v){struct context *c=v;c->trusts++;assert(p.receipt.epoch==8&&!memcmp(digest,c->expected,32));if(c->mode==2||(c->mode==3&&c->trusts>1))return 0;if(c->mode==6)c->original_pin->writer_pid++;if(c->mode==7)c->original_profile->receipt.epoch++;if(c->mode==8)c->original_claim->nonce[0]^=1;if(c->mode==9)c->original_receipt[96]^=1;return 1;}
int main(int argc,char **argv){assert(argc==5);unsigned mode=(unsigned)strtoul(argv[1],NULL,10);uint8_t data[1115];FILE *f=fopen(argv[4],"rb");assert(f&&fread(data,1,1115,f)==1115&&fgetc(f)==EOF&&!fclose(f));struct imortal_staged_admission_claim_v1 claim;assert(imortal_staged_admission_claim_v1_decode(data,864,&claim));struct imortal_staged_decision_profile_v1 profile={.receipt.epoch=8};memcpy(profile.receipt.public_key_der,data+864,91);assert(SHA256(profile.receipt.public_key_der,91,profile.receipt.fingerprint));memset(profile.authority_namespace,77,32);struct stat st;assert(!fstat(12,&st)&&!fcntl(12,F_SETFD,FD_CLOEXEC)&&!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));struct imortal_staged_replay_client_pin_v1 pin={.device=st.st_dev,.inode=st.st_ino,.creator_pid=(unsigned)strtoul(argv[2],NULL,10),.creator_uid=getuid(),.creator_gid=getgid(),.writer_pid=(unsigned)strtoul(argv[3],NULL,10),.writer_uid=getuid(),.writer_gid=getgid(),.timeout_ms=1000,.scope={1}};struct context context={.mode=mode,.original_pin=&pin,.original_profile=&profile,.original_claim=&claim,.original_receipt=data+955};assert(imortal_staged_admission_claim_v1_digest(&claim,context.expected));if(mode==5)data[955+96]^=1;struct imortal_staged_replay_decision_attempt_v1 state={0};int result=imortal_staged_replay_decision_v1_verify_once(&state,&profile,&claim,data+955,160,&pin,mode==10?NULL:clock_port,mode==11?NULL:current_port,&context);assert(result==(mode==0||(mode>=6&&mode<=9)));assert(atomic_load(&state.used)==1);unsigned clocks=context.clocks,trusts=context.trusts;assert(!imortal_staged_replay_decision_v1_verify_once(&state,&profile,&claim,data+955,160,&pin,clock_port,current_port,&context));assert(context.clocks==clocks&&context.trusts==trusts);if(result)assert(clocks==4&&trusts==2);printf("{\"passed\":true,\"clocks\":%u,\"trusts\":%u}\n",clocks,trusts);return 0;}
