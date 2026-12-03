#define main codec_fixture_acceptance_main
#include "test_sealed_core.c"
#undef main
#include "../sealed_lifecycle.h"
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
static unsigned commit_calls;static int commit_mode,fail_sync,sync_calls;
static struct imortal_record_commit_request last_request;
int __real_fsync(int);
int __wrap_fsync(int fd){
    if(++sync_calls==fail_sync){errno=EIO;return -1;}
    return __real_fsync(fd);
}
static int commit_record(struct imortal_record_commit_request request,
    struct imortal_engine_operation *forget_op,void *context){
    struct fixture *f=context;commit_calls++;last_request=request;
    assert(request.protocol_version==1 && !request.previous_revision && zero(request.previous_envelope_digest,32));
    assert(request.next.action==IMORTAL_FORGET && request.next.revision==1);
    assert(!memcmp(request.next.key_ref,request.seal_operation.key_ref,32));
    if(commit_mode==1)return 0;
    if(commit_mode==2)return 2; /* ambiguous response is not success */
    f->record=request.next;f->record_enabled=1;memcpy(f->current_blob,request.next.envelope_digest,32);
    *forget_op=request.seal_operation;forget_op->action=IMORTAL_FORGET;id(forget_op,500+commit_calls);
    memcpy(forget_op->message_digest,request.next.envelope_digest,32);
    if(commit_mode==3)forget_op->message_digest[0]^=1;
    if(commit_mode==4)f->record_enabled=0;
    if(commit_mode==5)memcpy(forget_op->operation_id,request.seal_operation.operation_id,32);
    return 1;
}
int main(void){
    char builder_root[4096];ssize_t n=readlink("/proc/self/exe",builder_root,sizeof(builder_root)-1);
    assert(n>0 && (size_t)n<sizeof(builder_root)-1);builder_root[n]=0;
    char *slash=strrchr(builder_root,'/');assert(slash);*slash=0;
    assert(imortal_runtime_guard_init()==0);struct fixture f={.allowed=1};
    assert(imortal_ed25519_init(current,&f)==0);
    struct imortal_storage_policy policy;
    memset(policy.engine_binding,0x11,32);memset(policy.release_policy,0x22,32);memset(policy.wrapping_key_version,0x33,32);
    f.master=imortal_guarded_alloc(32);assert(f.master&&getrandom(f.master,32,0)==32);
    assert(!imortal_ed25519_storage_configure(&policy,wrap,unwrap,&f,record_current,&f));
    for(unsigned scenario=0;scenario<8;scenario++){
        char path[4096];int count=snprintf(path,sizeof(path),"%s/lifecycle-storage-XXXXXX",builder_root);
        assert(count>0 && (size_t)count<sizeof(path));assert(mkdtemp(path));
        int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(directory>=0);
        struct imortal_engine_operation op={.action=IMORTAL_ENROLL,.purpose=IMORTAL_SOLANA};
        memset(op.scope_digest,0x44,32);memset(op.authorization_digest,0x55,32);id(&op,200+scenario*10);
        unsigned char ref[32],pub[32],signature[64],expected[64],previous[32]={0};
        assert(!imortal_ed25519_generate(&op,ref,pub));memcpy(op.key_ref,ref,32);hash(pub,32,op.public_key_digest);
        const unsigned char message[]="native-lifecycle-disposable-test";
        op.action=IMORTAL_SIGN;id(&op,201+scenario*10);hash(message,sizeof(message)-1,op.message_digest);
        assert(!imortal_ed25519_sign(&op,message,sizeof(message)-1,expected));
        seal_op(&op,1,202+scenario*10);commit_mode=scenario<=5?(int)scenario:0;
        sync_calls=0;fail_sync=scenario==6?1:scenario==7?2:0;unsigned calls=commit_calls;
        int result=imortal_sealed_persist_and_forget(directory,&op,1,0,previous,commit_record,&f);
        fail_sync=0;
        assert(result==(scenario?IMORTAL_LIFECYCLE_UNCERTAIN:IMORTAL_LIFECYCLE_COMPLETE));
        assert(commit_calls==calls+(scenario<6?1u:0u));
        /* Reusing the attempted revision cannot recommit or re-publish. */
        calls=commit_calls;id(&op,203+scenario*10);
        assert(imortal_sealed_persist_and_forget(directory,&op,1,0,previous,commit_record,&f)==IMORTAL_LIFECYCLE_DENIED);
        assert(commit_calls==calls);
        op.action=IMORTAL_SIGN;id(&op,204+scenario*10);hash(message,sizeof(message)-1,op.message_digest);
        if(!scenario){
            assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,signature)==-1);
            op.action=IMORTAL_RESTORE;id(&op,205);memcpy(op.message_digest,last_request.next.envelope_digest,32);
            f.record_enabled=0;unsigned released=f.unwraps;
            assert(imortal_sealed_restore_record(directory,&op)==IMORTAL_LIFECYCLE_DENIED&&f.unwraps==released);
            f.record_enabled=1;id(&op,206);sync_calls=0;fail_sync=1;
            assert(imortal_sealed_restore_record(directory,&op)==IMORTAL_LIFECYCLE_UNCERTAIN&&f.unwraps==released);
            fail_sync=0;id(&op,207);
            assert(imortal_sealed_restore_record(directory,&op)==IMORTAL_LIFECYCLE_COMPLETE);
            op.action=IMORTAL_SIGN;id(&op,208);hash(message,sizeof(message)-1,op.message_digest);
        }
        assert(!imortal_ed25519_sign(&op,message,sizeof(message)-1,signature)&&!memcmp(signature,expected,64));
        /* The owning unconfined build process removes the complete fixture
         * root after this executable exits; no dup is admitted for cleanup. */
        close(directory);
    }
    assert(!imortal_ed25519_close());assert(!imortal_guarded_free(f.master,32));
    puts("eight lifecycle scenarios plus gated restore/replay checks passed; synthetic providers only");
    return 0;
}
