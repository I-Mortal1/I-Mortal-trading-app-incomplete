#define _GNU_SOURCE
#include "worker.h"
#include "treasury_jit_gate.h"
#include "runtime_guard.h"
#include "filesystem_guard.h"
#include <errno.h>
#include <openssl/evp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_FRAME 8480
static const unsigned char magic[8]={'I','M','N','E','D','0','0','2'};
struct reference { int used; unsigned purpose; unsigned char ref[32], pubhash[32], scope[32], envelope[32]; };
static int format(char *out,size_t capacity,const char *text,...) __attribute__((format(printf,3,4)));
static int format(char *out,size_t capacity,const char *text,...) {
    va_list args;va_start(args,text);int n=vsnprintf(out,capacity,text,args);va_end(args);
    return n>=0 && (size_t)n<capacity ? 0 : -1;
}
static void hex(const unsigned char in[32],char out[65]) {
    static const char digits[]="0123456789abcdef";
    for(size_t i=0;i<32;++i){out[2*i]=digits[in[i]>>4];out[2*i+1]=digits[in[i]&15];}out[64]=0;
}
static int hash(const void *input,size_t size,unsigned char output[32]) {
    size_t n=0;return EVP_Q_digest(NULL,"SHA256","provider=default",input,size,output,&n)==1 && n==32 ? 0:-1;
}
static int derived(const char *domain,const unsigned char parent[32],unsigned char out[32]) {
    unsigned char data[128];size_t size=strlen(domain);
    if(size+32>sizeof(data))return -1;
    memcpy(data,domain,size);memcpy(data+size,parent,32);return hash(data,size+32,out);
}
static uint32_t number(const unsigned char *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static void put_number(unsigned char *p,uint32_t n){p[0]=(unsigned char)(n>>24);p[1]=(unsigned char)(n>>16);p[2]=(unsigned char)(n>>8);p[3]=(unsigned char)n;}
static int zero(const unsigned char *p,size_t n){unsigned char v=0;for(size_t i=0;i<n;++i)v|=p[i];return v==0;}
static int same_key(struct imortal_engine_operation a,struct imortal_engine_operation b){
    return a.purpose==b.purpose && !memcmp(a.key_ref,b.key_ref,32) &&
        !memcmp(a.scope_digest,b.scope_digest,32) && !memcmp(a.public_key_digest,b.public_key_digest,32);
}
static int persist_key(const struct imortal_worker_storage *storage,struct imortal_engine_operation key){
    if(!storage)return 0; /* Explicit ephemeral entry point only. */
    struct imortal_worker_storage_plan plan={0};
    if(storage->plan(IMORTAL_WORKER_SEAL_PLAN,key,&plan,storage->lifecycle_context)!=1 ||
       plan.seal.action!=IMORTAL_SEAL || !same_key(key,plan.seal))return -1;
    struct imortal_engine_operation seal=plan.seal;
    if(imortal_sealed_persist_and_forget(storage->directory,&plan.seal,plan.revision,
       plan.previous_revision,plan.previous_digest,storage->commit,storage->lifecycle_context)!=IMORTAL_LIFECYCLE_COMPLETE)
        return -1;
    memset(&plan,0,sizeof(plan));
    if(storage->plan(IMORTAL_WORKER_RESTORE_PLAN,key,&plan,storage->lifecycle_context)!=1 ||
       plan.restore.action!=IMORTAL_RESTORE || !same_key(key,plan.restore) ||
       !memcmp(seal.operation_id,plan.restore.operation_id,32))return -1;
    return imortal_sealed_restore_record(storage->directory,&plan.restore)==IMORTAL_LIFECYCLE_COMPLETE?0:-1;
}
static int reply(int fd,unsigned op,unsigned status,const unsigned char *body,size_t length) {
    unsigned char frame[256];
    if(length>sizeof(frame)-16 || imortal_runtime_guard_check()!=0)return -1;
    memcpy(frame,magic,8);frame[8]=(unsigned char)op;frame[9]=(unsigned char)status;frame[10]=frame[11]=0;put_number(frame+12,(uint32_t)length);
    if(length)memcpy(frame+16,body,length);
    return send(fd,frame,length+16,MSG_NOSIGNAL)==(ssize_t)(length+16)?0:-1;
}
static int scope_json(const unsigned char *body,char out[512],unsigned *purpose,unsigned char digest[32]) {
    uint32_t revision=number(body+128);*purpose=body[132];
    if(!revision || revision>0x7fffffff || (*purpose!=IMORTAL_SOLANA && *purpose!=IMORTAL_ROBINHOOD) || !zero(body+133,3))return -1;
    char account[65],device[65],key[65],network[65];hex(body,account);hex(body+32,device);hex(body+64,key);hex(body+96,network);
    if(format(out,512,"{\"account_ref\":\"%s\",\"device_ref\":\"%s\",\"key_ref\":\"%s\",\"network_ref\":\"%s\",\"protocol\":\"%s\",\"revision\":%u}",account,device,key,network,*purpose==IMORTAL_SOLANA?"imortal-tee-solana-key-v1":"imortal-tee-robinhood-key-v1",revision)!=0)return -1;
    return hash(out,strlen(out),digest);
}
static int enroll(int fd,const struct imortal_worker_config *config,
    const unsigned char *body,struct reference refs[15],const struct imortal_engine_operation *receipt_key,
    const struct imortal_worker_storage *storage) {
    size_t slot;for(slot=0;slot<15 && refs[slot].used;++slot){}
    if(slot==15)return -1;
    char scope[512],binding[65],authorization[65],nonce[65],operation[1024];
    struct imortal_engine_operation op={.action=IMORTAL_ENROLL};
    if(scope_json(body,scope,&op.purpose,op.scope_digest)!=0)return -1;
    hex(config->engine_binding,binding);hex(body+136,authorization);hex(body+168,nonce);
    memcpy(op.authorization_digest,body+136,32);
    if(format(operation,sizeof(operation),"{\"authorization_digest\":\"%s\",\"engine_binding\":\"%s\",\"nonce\":\"%s\",\"protocol\":\"imortal-native-ed25519-enroll-v2\",\"scope\":%s}",authorization,binding,nonce,scope)!=0 || hash(operation,strlen(operation),op.operation_id)!=0)return -1;
    unsigned char output[192],public_hash[32],parent[32];memcpy(parent,op.operation_id,32);
    if(imortal_ed25519_generate(&op,output,output+32)!=0 || hash(output+32,32,public_hash)!=0)return -1;
    op.action=IMORTAL_SIGN;memcpy(op.key_ref,output,32);memcpy(op.public_key_digest,public_hash,32);memcpy(op.message_digest,parent,32);
    if(persist_key(storage,op)!=0)return -2; /* Terminal: lifecycle may be uncertain. */
    if(derived("imortal-native-possession-v2",parent,op.operation_id)!=0 || imortal_ed25519_sign(&op,(const unsigned char*)operation,strlen(operation),output+128)!=0)return -1;
    char ref[65],pub[65],parent_hex[65],payload[512];hex(output,ref);hex(output+32,pub);hex(parent,parent_hex);
    if(format(payload,sizeof(payload),"{\"engine_binding\":\"%s\",\"engine_key_ref\":\"%s\",\"operation_digest\":\"%s\",\"protocol\":\"imortal-native-ed25519-enrollment-receipt-v2\",\"public_key\":\"%s\"}",binding,ref,parent_hex,pub)!=0)return -1;
    struct imortal_engine_operation signing=*receipt_key;signing.action=IMORTAL_SIGN;
    memcpy(signing.authorization_digest,body+136,32);
    if(derived("imortal-native-receipt-v2",parent,signing.operation_id)!=0 || hash(payload,strlen(payload),signing.message_digest)!=0 || imortal_ed25519_sign(&signing,(const unsigned char*)payload,strlen(payload),output+64)!=0)return -1;
    char signature[89],possession[89],envelope[4096];
    if(EVP_EncodeBlock((unsigned char*)signature,output+64,64)!=88 || EVP_EncodeBlock((unsigned char*)possession,output+128,64)!=88)return -1;
    if(format(envelope,sizeof(envelope),"{\"engine_binding\":\"%s\",\"engine_key_ref\":\"%s\",\"enrollment_operation\":%s,\"enrollment_receipt\":{\"payload\":%s,\"possession_signature\":\"%s\",\"signature\":\"%s\"},\"protocol\":\"imortal-native-ed25519-reference-v2\",\"public_key\":\"%s\",\"scope\":%s}",binding,ref,operation,payload,possession,signature,pub,scope)!=0 || hash(envelope,strlen(envelope),refs[slot].envelope)!=0)return -1;
    if(storage){
        struct imortal_worker_reference_record record={.protocol_version=1,.purpose=op.purpose};
        memcpy(record.engine_binding,config->engine_binding,32);memcpy(record.receipt_key_ref,receipt_key->key_ref,32);
        memcpy(record.receipt_public_key_digest,receipt_key->public_key_digest,32);
        memcpy(record.key_ref,output,32);memcpy(record.public_key,output+32,32);
        memcpy(record.scope_digest,op.scope_digest,32);memcpy(record.reference_envelope_digest,refs[slot].envelope,32);
        memcpy(record.enrollment_operation_digest,parent,32);memcpy(record.authorization_digest,body+136,32);
        if(imortal_runtime_guard_check()!=0||
           storage->reference_registry(IMORTAL_REFERENCE_COMMIT,record,storage->reference_context)!=1||
           imortal_runtime_guard_check()!=0||
           storage->reference_registry(IMORTAL_REFERENCE_CURRENT,record,storage->reference_context)!=1||
           imortal_runtime_guard_check()!=0)return -2;
    }
    refs[slot].used=1;refs[slot].purpose=op.purpose;memcpy(refs[slot].ref,output,32);memcpy(refs[slot].pubhash,public_hash,32);memcpy(refs[slot].scope,op.scope_digest,32);
    return reply(fd,1,0,output,sizeof(output));
}
static int sign_request(int fd,const struct imortal_worker_config *config,const unsigned char *body,size_t size,struct reference refs[15]) {
    if(size<268 || number(body+264)!=size-268)return -1;
    unsigned purpose;char scope[512];unsigned char scope_hash[32];
    if(scope_json(body,scope,&purpose,scope_hash)!=0)return -1;
    struct reference *ref=NULL;
    for(size_t i=0;i<15;++i)if(refs[i].used && memcmp(refs[i].ref,body+168,32)==0)ref=&refs[i];
    if(!ref || ref->purpose!=purpose || memcmp(ref->scope,scope_hash,32) || memcmp(ref->envelope,body+200,32))return -1;
    unsigned char message_hash[32];if(hash(body+268,size-268,message_hash)!=0 || memcmp(message_hash,body+232,32))return -1;
    char binding[65],authorization[65],key[65],envelope[65],message[65],operation[1280];
    hex(config->engine_binding,binding);hex(body+136,authorization);hex(body+168,key);hex(body+200,envelope);hex(message_hash,message);
    if(format(operation,sizeof(operation),"{\"authorization_digest\":\"%s\",\"engine_binding\":\"%s\",\"engine_key_ref\":\"%s\",\"envelope_digest\":\"%s\",\"message_sha256\":\"%s\",\"protocol\":\"imortal-native-ed25519-sign-v2\",\"scope\":%s}",authorization,binding,key,envelope,message,scope)!=0)return -1;
    struct imortal_engine_operation op={.action=IMORTAL_SIGN,.purpose=purpose};unsigned char signature[64];
    memcpy(op.scope_digest,scope_hash,32);memcpy(op.authorization_digest,body+136,32);memcpy(op.key_ref,ref->ref,32);memcpy(op.public_key_digest,ref->pubhash,32);memcpy(op.message_digest,message_hash,32);
    if(hash(operation,strlen(operation),op.operation_id)!=0 || imortal_ed25519_sign(&op,body+268,size-268,signature)!=0)return -1;
    return reply(fd,2,0,signature,64);
}
static int worker_run(int fd,const struct imortal_worker_config *configuration,imortal_engine_authority authority,void *context,
    const struct imortal_worker_storage *storage,imortal_recovery_load load,
    imortal_recovery_current registry_current,void *recovery_context) {
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if(!configuration)return -1;
    struct imortal_worker_config frozen=*configuration;const struct imortal_worker_config *config=&frozen;
    if(!authority || config->client_pid<=0 || zero(config->engine_binding,32) || zero(config->bootstrap_operation,32) || zero(config->bootstrap_authorization,32))return -1;
    struct ucred peer;socklen_t n=sizeof(peer);int type=0;socklen_t t=sizeof(type);struct sockaddr_un address;socklen_t a=sizeof(address);
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&t)!=0 || type!=SOCK_SEQPACKET || getsockname(fd,(struct sockaddr*)&address,&a)!=0 || address.sun_family!=AF_UNIX || getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&n)!=0 || peer.pid!=config->client_pid || peer.uid!=config->client_uid)return -1;
    int declared[2]={fd,-1};size_t declared_count=1;
    if(storage){
        struct stat directory;int flags=fcntl(storage->directory,F_GETFL);
        if(flags<0 || (flags&O_ACCMODE)!=O_RDONLY || fstat(storage->directory,&directory) ||
           !S_ISDIR(directory.st_mode) || directory.st_uid!=geteuid() || (directory.st_mode&07777)!=0700)return -1;
        declared[declared_count++]=storage->directory;
    }
    /* Before guard/key/provider initialization: no hidden inherited capability
     * is accepted. Future provider channels need an explicitly reviewed profile. */
    if(imortal_runtime_guard_null_standard_streams() ||
       imortal_runtime_guard_inherited_descriptors(declared,declared_count))return -1;
    struct timeval timeout={5,0};
    int passcred=1;
    if(setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&passcred,sizeof(passcred))!=0 || setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))!=0 || setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))!=0 || imortal_runtime_guard_init()!=0 || imortal_filesystem_guard(storage?storage->directory:-1)!=0 || imortal_ed25519_init(authority,context)!=0)return -1;
    struct imortal_engine_operation receipt={.action=IMORTAL_ENROLL,.purpose=IMORTAL_RECEIPT};
    memcpy(receipt.operation_id,config->bootstrap_operation,32);memcpy(receipt.authorization_digest,config->bootstrap_authorization,32);memcpy(receipt.scope_digest,config->engine_binding,32);
    unsigned char hello[64];memcpy(hello,config->engine_binding,32);
    int result=-1;
    struct reference refs[15]={{0}};
    if(storage && imortal_ed25519_storage_configure(&storage->policy,storage->wrap,storage->unwrap,
       storage->dek_context,storage->current,storage->record_context)!=0)goto done;
    if(load){
        struct imortal_worker_recovery candidate={0};unsigned char receipt_hash[32];
        if(!storage||!registry_current||load(&candidate,recovery_context)!=1)goto done;
        const struct imortal_worker_recovery recovered=candidate;
        if(recovered.protocol_version!=1||recovered.count>IMORTAL_RECOVERY_KEYS||
           memcmp(recovered.engine_binding,config->engine_binding,32)||
           recovered.receipt_restore.action!=IMORTAL_RESTORE||recovered.receipt_restore.purpose!=IMORTAL_RECEIPT||
           memcmp(recovered.receipt_restore.scope_digest,config->engine_binding,32)||
           hash(recovered.receipt_public_key,32,receipt_hash)!=0||
           memcmp(receipt_hash,recovered.receipt_restore.public_key_digest,32)||
           registry_current(recovered,recovery_context)!=1)goto done;
        /* Validate the complete bounded registry before restoring any key. */
        for(unsigned i=0;i<recovered.count;i++){
            const struct imortal_worker_recovered_key *entry=&recovered.keys[i];
            if(entry->restore.action!=IMORTAL_RESTORE||
               (entry->restore.purpose!=IMORTAL_SOLANA&&entry->restore.purpose!=IMORTAL_ROBINHOOD)||
               zero(entry->reference_envelope_digest,32)||
               !memcmp(entry->restore.key_ref,recovered.receipt_restore.key_ref,32))goto done;
            for(unsigned j=0;j<i;j++)if(!memcmp(entry->restore.key_ref,recovered.keys[j].restore.key_ref,32)||
               !memcmp(entry->reference_envelope_digest,recovered.keys[j].reference_envelope_digest,32))goto done;
        }
        receipt=recovered.receipt_restore;
        if(imortal_sealed_restore_record(storage->directory,&receipt)!=IMORTAL_LIFECYCLE_COMPLETE)goto done;
        memcpy(hello+32,recovered.receipt_public_key,32);
        for(unsigned i=0;i<recovered.count;i++){
            const struct imortal_worker_recovered_key *entry=&recovered.keys[i];
            if(registry_current(recovered,recovery_context)!=1||
               imortal_sealed_restore_record(storage->directory,&entry->restore)!=IMORTAL_LIFECYCLE_COMPLETE)goto done;
            refs[i].used=1;refs[i].purpose=entry->restore.purpose;
            memcpy(refs[i].ref,entry->restore.key_ref,32);memcpy(refs[i].pubhash,entry->restore.public_key_digest,32);
            memcpy(refs[i].scope,entry->restore.scope_digest,32);memcpy(refs[i].envelope,entry->reference_envelope_digest,32);
        }
        if(registry_current(recovered,recovery_context)!=1)goto done;
    } else if(imortal_ed25519_generate(&receipt,receipt.key_ref,hello+32)!=0 || hash(hello+32,32,receipt.public_key_digest)!=0 ||
       persist_key(storage,receipt)!=0)goto done;
    if(reply(fd,0,0,hello,64)!=0)goto done;
    /* generate's output may alias only its own public local fields. */
    for(unsigned requests=0;requests<512;++requests){
        unsigned char packet[MAX_FRAME];struct iovec io={packet,sizeof(packet)};
        union { struct cmsghdr alignment;unsigned char bytes[128]; } control={0};
        struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
        ssize_t size=recvmsg(fd,&msg,MSG_CMSG_CLOEXEC);
        /* On error the kernel need not replace msg_controllen/control. Never
         * interpret stale or uninitialized bytes as installed descriptors. */
        if(size<0)break;
        unsigned credentials=0;int bad_control=0;
        for(struct cmsghdr *header=CMSG_FIRSTHDR(&msg);header;header=CMSG_NXTHDR(&msg,header)) {
            if(header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_RIGHTS && header->cmsg_len>=CMSG_LEN(0)) {
                size_t count=(header->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int*)CMSG_DATA(header);
                for(size_t i=0;i<count;++i)(void)close(fds[i]);
                bad_control=1;
            } else if(header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_CREDENTIALS && header->cmsg_len==CMSG_LEN(sizeof(struct ucred))) {
                struct ucred sender;memcpy(&sender,CMSG_DATA(header),sizeof(sender));++credentials;
                if(sender.pid!=config->client_pid || sender.uid!=config->client_uid)bad_control=1;
            } else {
                bad_control=1;
            }
        }
        /* Only control-free EOF is a clean disconnect. Empty seqpackets with
         * credentials/rights or truncated ancillary data are protocol errors. */
        if(size==0 && msg.msg_controllen==0 && !(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))){result=0;break;}
        if(size<16 || msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC) || bad_control || credentials!=1 || memcmp(packet,magic,8) || !zero(packet+9,3) || number(packet+12)!=(uint32_t)(size-16))break;
        unsigned op=packet[8];int status=-1;
        if(op==3 && size==16){result=reply(fd,3,0,NULL,0);break;}
        if(op==1 && size==216)status=enroll(fd,config,packet+16,refs,&receipt,storage);
        if(op==2)status=sign_request(fd,config,packet+16,(size_t)size-16,refs);
        if(status!=0 && reply(fd,op,1,NULL,0)!=0)break;
        if(status==-2)break;
    }
done:
    if(imortal_ed25519_close()!=0)result=-1;
    return result;
}
int imortal_ed25519_worker_run(int fd,const struct imortal_worker_config *config,imortal_engine_authority authority,void *context){
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    return worker_run(fd,config,authority,context,NULL,NULL,NULL,NULL);
}
int imortal_ed25519_worker_run_protected(int fd,const struct imortal_worker_config *config,
    imortal_engine_authority authority,void *context,const struct imortal_worker_storage *input){
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if(!config||!input)return -1;
    struct imortal_worker_storage storage=*input;
    if(!storage.wrap||!storage.unwrap||!storage.current||!storage.commit||!storage.plan||!storage.reference_registry||
       memcmp(storage.policy.engine_binding,config->engine_binding,32))return -1;
    return worker_run(fd,config,authority,context,&storage,NULL,NULL,NULL);
}
int imortal_ed25519_worker_run_recovered(int fd,const struct imortal_worker_config *config,
    imortal_engine_authority authority,void *context,const struct imortal_worker_storage *input,
    imortal_recovery_load load,imortal_recovery_current current_registry,void *recovery_context){
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if(!config||!input||!load||!current_registry)return -1;
    struct imortal_worker_storage storage=*input;
    if(!storage.wrap||!storage.unwrap||!storage.current||!storage.commit||!storage.plan||!storage.reference_registry||
       memcmp(storage.policy.engine_binding,config->engine_binding,32))return -1;
    return worker_run(fd,config,authority,context,&storage,load,current_registry,recovery_context);
}
