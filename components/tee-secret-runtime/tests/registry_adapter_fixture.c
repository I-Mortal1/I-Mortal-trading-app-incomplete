#include "../registry_adapter.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "adapter_vectors.h"
struct fixture {int mode,exchanged;uint64_t now;struct imortal_registry_adapter *adapter;struct imortal_worker_reference_record record;};
static int clock_fixture(uint64_t *value,void *context){*value=((struct fixture*)context)->now;return 1;}
static int admission(struct imortal_registry_profile profile,void *context){
    (void)profile;struct fixture *f=context;return !(f->mode==6&&f->exchanged);
}
static int io_exact(int fd,unsigned char *bytes,size_t length,int writing){
    size_t offset=0;while(offset<length){ssize_t n=writing?write(fd,bytes+offset,length-offset):read(fd,bytes+offset,length-offset);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return 0;
        offset+=(size_t)n;
    }return 1;
}
static int exchange(const unsigned char *request,size_t length,unsigned char response[1024],size_t *response_length,void *context){
    struct fixture *f=context;unsigned char frame[4];assert(length<2048);
    assert(!imortal_registry_worker_callback(IMORTAL_REFERENCE_CURRENT,f->record,f->adapter)); /* no reentry */
    if(f->mode==16){
        char *nonce=strstr((char*)request,"\"nonce\":\"");assert(nonce);nonce+=9;*nonce=*nonce=='0'?'1':'0';
    }
    for(unsigned i=0;i<4;i++)frame[3-i]=(unsigned char)(length>>(8*i));
    if(!io_exact(STDOUT_FILENO,frame,4,1)||!io_exact(STDOUT_FILENO,(unsigned char*)request,length,1)||!io_exact(STDIN_FILENO,frame,4,0))return 0;
    size_t n=0;for(unsigned i=0;i<4;i++)n=(n<<8)|frame[i];
    if(n>1024||n>*response_length||!io_exact(STDIN_FILENO,response,n,0))return 0;
    *response_length=n;f->exchanged++;
    if(f->mode==1||(f->mode>=9&&f->mode<=15)){
        struct imortal_registry_receipt invalid;memset(&invalid,0xaa,sizeof(invalid));
        assert(!imortal_registry_decode(response,n,&invalid));
        const unsigned char *bytes=(const unsigned char*)&invalid;
        for(size_t i=0;i<sizeof(invalid);i++)assert(!bytes[i]);
    }
    if(f->mode==4)f->now=1015;
    if(f->mode==5)f->adapter->config.profile.key_version[0]='x';
    if(f->mode==8)*response_length=1025;
    return f->mode==7?2:1;
}
int main(int argc,char **argv){
    if(argc!=2)return 2;
    int mode=atoi(argv[1]);if(mode<0||mode>16)return 2;
    assert(!imortal_runtime_guard_init());struct imortal_registry_adapter adapter={0};
    struct fixture f={.mode=mode,.now=1000,.adapter=&adapter};
    struct imortal_registry_adapter_config config={.clock=clock_fixture,.admitted=admission,.exchange=exchange,.context=&f};
    memcpy(config.profile.public_key_der,public_key,sizeof(public_key));config.profile.public_key_length=sizeof(public_key);
    memcpy(config.profile.key_version,TEST_VERSION,sizeof(TEST_VERSION));
    memset(config.engine_binding,0x11,32);memset(config.receipt_key_ref,0x22,32);memset(config.receipt_public_key_digest,0x33,32);
    assert(imortal_registry_adapter_init(&adapter,&config));assert(!imortal_registry_adapter_init(&adapter,&config));
    config.profile.key_version[0]='x'; /* init owns a frozen copy */
    f.record.protocol_version=1;f.record.purpose=1;
    memcpy(f.record.engine_binding,adapter.config.engine_binding,32);memcpy(f.record.receipt_key_ref,adapter.config.receipt_key_ref,32);
    memcpy(f.record.receipt_public_key_digest,adapter.config.receipt_public_key_digest,32);
    memset(f.record.key_ref,0x44,32);memset(f.record.public_key,0x55,32);memset(f.record.scope_digest,0x66,32);
    memset(f.record.reference_envelope_digest,0x77,32);memset(f.record.enrollment_operation_digest,0x88,32);
    memset(f.record.authorization_digest,0x99,32);
    int accepted=imortal_registry_worker_callback(IMORTAL_REFERENCE_COMMIT,f.record,&adapter);
    assert(accepted==(mode==0||mode==3||mode==5));
    assert(adapter.burned_count==1&&f.exchanged==1);
    assert(!imortal_registry_worker_callback(IMORTAL_REFERENCE_COMMIT,f.record,&adapter));assert(f.exchanged==1);
    if(mode==0||mode==3){
        assert(imortal_registry_worker_callback(IMORTAL_REFERENCE_CURRENT,f.record,&adapter)==(mode==0));
        assert(f.exchanged==2);
    }
    return 0;
}
