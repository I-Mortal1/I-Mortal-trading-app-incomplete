#define _GNU_SOURCE
#include "control_approval.h"
#include <assert.h>
#include <openssl/bn.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
static unsigned mode;
static uint64_t number(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=v<<8|p[i];return v;}
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-1-i]=(uint8_t)(v>>(8*i));}
struct fixture {unsigned clocks,admissions;uint64_t now;struct imortal_control_approval *state;struct imortal_control_approval_profile *original;uint8_t *request,*response;};
static int clock_port(uint64_t *out,void *context){struct fixture *f=context;f->clocks++;*out=f->now;
 if(mode==39)return 0;
 if(mode==13){if(f->clocks==2)*out+=100;
 if(f->clocks>=3)*out+=50;}
 if(mode==38&&f->clocks>=2)*out+=6000;
 if((mode==12&&f->clocks>=3)||(mode==37&&f->clocks>=4))*out+=6000;
 return 1;
}
static int admission(struct imortal_control_approval_profile profile,const uint8_t request[132],void *context){struct fixture *f=context;f->admissions++;
 if(mode==14||mode==40)return mode==40?-1:0;
 if(mode==15&&f->admissions>=2)return 0;
 if(mode==16&&f->admissions>=3)return 0;
 if(mode==17||(mode==50&&f->admissions>=2))((uint8_t *)request)[100]^=1;
 if(mode==18&&f->admissions==2){f->original->actor_pid++;f->request[100]^=1;f->response[56]^=1;}
 if(mode==33){uint64_t expiry=9;assert(!imortal_control_approval_verify(f->state,f->response,120,&expiry)&&expiry==0);}
 if(mode==53&&f->admissions>=2){uint64_t expiry=9;assert(!imortal_control_approval_verify(f->state,f->response,120,&expiry)&&expiry==0);}
 if(mode==51)profile.public_key_der[0]^=1;
 return profile.epoch>0;
}
struct thread_args {struct imortal_control_approval *state;uint8_t *packet;};
static void *foreign_thread(void *context){struct thread_args *a=context;uint64_t expiry=7;assert(!imortal_control_approval_verify(a->state,a->packet,120,&expiry)&&!expiry);return NULL;}
int main(int argc,char **argv){
 assert(argc==3);mode=(unsigned)atoi(argv[2]);assert(mode<54);uint8_t data[472];FILE *file=fopen(argv[1],"rb");assert(file&&fread(data,1,472,file)==472&&!fclose(file));
 struct imortal_control_approval_profile p={0};memcpy(p.public_key_der,data,91);memcpy(p.authority_sha256,data+91,32);memcpy(p.channel_key_sha256,data+123,32);memcpy(p.channel_binding_sha256,data+155,32);p.epoch=number(data+187,8);p.actor_pid=(uint32_t)number(data+195,4);p.actor_uid=(uint32_t)number(data+199,4);p.creator_pid=(uint32_t)number(data+203,4);p.creator_uid=(uint32_t)number(data+207,4);
 uint8_t request[132],response[121]={0},canonical[132];memcpy(request,data+211,132);memcpy(response,data+343,120);uint64_t now=number(data+463,8);int wrong_domain=data[471];assert(wrong_domain==0||wrong_domain==1);
 assert(imortal_control_approval_request(&p,(unsigned)number(request+16,4),request+68,request+100,canonical)&&!memcmp(canonical,request,132));
 if(mode==1)response[0]^=1;
 if(mode==2)response[8]^=1;
 if(mode==3)response[56]^=1;
 if(mode==4){BIGNUM *order=NULL,*s=BN_bin2bn(response+88,32,NULL);assert(s&&BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")&&BN_sub(s,order,s)&&BN_bn2binpad(s,response+88,32)==32);BN_free(order);BN_free(s);}
 if(mode==5)memset(response+56,0,32);
 if(mode==6)memset(response+88,0,32);
 if(mode==7)memcpy(response+48,response+40,8);
 if(mode==8)memset(response+40,0,8);
 if(mode==9)put(response+48,number(response+40,8)+16,8);
 if(mode==10)now+=10000;
 if(mode==11)now-=1000;
 if(mode==19)put(request+16,0,4);
 if(mode==20)put(request+16,4,4);
 if(mode==21)p.authority_sha256[0]^=1;
 if(mode==22)memcpy(p.channel_key_sha256,p.authority_sha256,32);
 if(mode==23)p.epoch++;
 if(mode==24)p.actor_pid++;
 if(mode==25){memset(p.public_key_der+26,0,65);assert(SHA256(p.public_key_der,91,p.authority_sha256));}
 if(mode==41)p.epoch=0;
 if(mode==42)p.epoch=(uint64_t)1<<63;
 if(mode==43)memset(request+68,0,32);
 if(mode==44)memset(request+100,0,32);
 if(mode==45)p.creator_pid=p.actor_pid;
 if(mode==46)p.creator_uid=0;
 if(mode==47)p.actor_uid=0;
 if(mode==48)memset(p.channel_binding_sha256,0,32);
 if(mode==52)request[68]^=1;
 if(mode==36){uint8_t zero[32]={0},out[132];memset(out,9,132);assert(!imortal_control_approval_request(&p,1,request+68,zero,out));for(unsigned i=0;i<132;i++)assert(out[i]==0);}
 struct imortal_control_approval state={0};struct fixture f={.now=now,.state=&state,.original=&p,.request=request,.response=response};
 int begun=imortal_control_approval_begin(&state,&p,request,mode==28?131:132,mode==27?NULL:clock_port,mode==26?NULL:admission,&f);
 if(mode==32)assert(!imortal_control_approval_begin(&state,&p,request,132,clock_port,admission,&f)&&state.finished);
 if(mode==34&&begun){pid_t child=fork();assert(child>=0);
 if(!child){uint64_t expiry=8;_exit(imortal_control_approval_verify(&state,response,120,&expiry)||expiry?1:0);}int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&!WEXITSTATUS(status));}
 if(mode==35&&begun){pthread_t thread;struct thread_args args={&state,response};assert(!pthread_create(&thread,NULL,foreign_thread,&args)&&!pthread_join(thread,NULL));assert(state.finished);}
 if(mode==49&&begun){state.started.tv_sec-=6;state.last.tv_sec-=6;}
 uint64_t expiry=7;int result=begun?imortal_control_approval_verify(&state,response,mode==29?119:mode==30?121:120,mode==31?NULL:&expiry):0;
 /* I_Mortal duplicate staging/foreign-owner failure consumes this local attempt. */
 int valid=!wrong_domain&&(mode==0||mode==18||mode==34||mode==36||mode==51);
 assert(result==valid);
 if(result)assert(expiry==number(data+391,8)*1000);else if(begun&&mode!=31)assert(!expiry);
 expiry=7;assert(!imortal_control_approval_verify(&state,data+343,120,&expiry)&&!expiry);return 0;
}
