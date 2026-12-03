#define main codec_fixture_acceptance_main
#include "test_sealed_core.c"
#undef main
#include "../worker.h"
#include <dirent.h>
#include <fcntl.h>
#include <sys/socket.h>
#include "filesystem_probe.h"
static int confined_current(enum imortal_engine_phase phase,struct imortal_engine_operation op,void *context){
    assert_filesystem_confined();
    return current(phase,op,context);
}
/* TEST ONLY: random native software master and permissive operation authority.
 * Neither this executable nor these synthetic providers are packaged. */
static unsigned operation_counter=1000;
static int failure_mode;
static struct imortal_worker_reference_record reference_records[15];
static unsigned reference_count;
static int reference_registry_fixture(enum imortal_reference_phase phase,struct imortal_worker_reference_record record,void *context){
    struct fixture *f=context;unsigned char public_digest[32];hash(record.public_key,32,public_digest);
    if(record.protocol_version!=1 || record.purpose!=f->record.purpose ||
       memcmp(record.key_ref,f->record.key_ref,32) || memcmp(record.scope_digest,f->record.scope_digest,32)||
       memcmp(public_digest,f->record.public_key_digest,32)||zero(record.reference_envelope_digest,32)||
       zero(record.receipt_key_ref,32)||zero(record.receipt_public_key_digest,32)||
       zero(record.enrollment_operation_digest,32)||zero(record.authorization_digest,32))return 0;
    if(phase==IMORTAL_REFERENCE_COMMIT){
        if(failure_mode==10)return 0;
        if(failure_mode==11)return 2;
        if(reference_count>=15)return 0;
        for(unsigned i=0;i<reference_count;i++)if(!memcmp(reference_records[i].key_ref,record.key_ref,32))return 0;
        reference_records[reference_count++]=record;return 1;
    }
    if(phase==IMORTAL_REFERENCE_CURRENT){
        if(failure_mode==12)return 0;
        for(unsigned i=0;i<reference_count;i++)if(!memcmp(reference_records[i].key_ref,record.key_ref,32)){
            /* Struct fields contain only fixed public values. Compare the exact
             * record stored by this synthetic in-process fixture. */
            return !memcmp(&reference_records[i],&record,sizeof(record));
        }
    }
    return 0;
}
#ifdef IMORTAL_RECOVERY_FIXTURE
static int recovery_manifest_channel;
static int recovery_directory,registry_checks;
static struct imortal_committed_record recovery_records[2];
static struct imortal_worker_recovery *loaded_snapshot;
static void select_recovery_record(const unsigned char key_ref[32],struct fixture *f){
    for(unsigned i=0;i<2;i++)if(!memcmp(recovery_records[i].key_ref,key_ref,32)){
        f->record=recovery_records[i];memcpy(f->current_blob,f->record.envelope_digest,32);return;
    }
}
static int recovery_authority(enum imortal_engine_phase phase,struct imortal_engine_operation op,void *context){
    if(op.action==IMORTAL_RESTORE)select_recovery_record(op.key_ref,context);
    return confined_current(phase,op,context);
}
static int recovery_record_current(struct imortal_committed_record q,void *context){
    select_recovery_record(q.key_ref,context);return record_current(q,context);
}
#endif
static int commit_fixture(struct imortal_record_commit_request request,
    struct imortal_engine_operation *forget_op,void *context){
    struct fixture *f=context;
    if((failure_mode==3 && request.next.purpose==IMORTAL_RECEIPT)||
       (failure_mode==4 && request.next.purpose!=IMORTAL_RECEIPT))return 0;
    if(failure_mode==6 && request.next.purpose!=IMORTAL_RECEIPT)return 2;
    if(request.protocol_version!=1||request.previous_revision||!zero(request.previous_envelope_digest,32))return 0;
    f->record=request.next;f->record_enabled=1;memcpy(f->current_blob,request.next.envelope_digest,32);
    if(failure_mode==8 && request.next.purpose!=IMORTAL_RECEIPT)f->record_enabled=0;
    *forget_op=request.seal_operation;forget_op->action=IMORTAL_FORGET;id(forget_op,++operation_counter);
    memcpy(forget_op->message_digest,request.next.envelope_digest,32);return 1;
}
static int plan_fixture(enum imortal_worker_plan_phase phase,struct imortal_engine_operation key,
    struct imortal_worker_storage_plan *plan,void *context){
    struct fixture *f=context;
    if(failure_mode==7 && key.purpose==IMORTAL_RECEIPT)return 0;
    if(!f->master){f->master=imortal_guarded_alloc(32);if(!f->master||getrandom(f->master,32,0)!=32)return 0;}
    if(phase==IMORTAL_WORKER_SEAL_PLAN){
        plan->seal=key;seal_op(&plan->seal,1,++operation_counter);plan->revision=1;return 1;
    }
    if(phase==IMORTAL_WORKER_RESTORE_PLAN){
        plan->restore=key;plan->restore.action=IMORTAL_RESTORE;id(&plan->restore,++operation_counter);
        if(failure_mode==5 && key.purpose!=IMORTAL_RECEIPT)plan->restore.scope_digest[0]^=1;
        memcpy(plan->restore.message_digest,f->current_blob,32);return 1;
    }
    return 0;
}
#ifdef IMORTAL_RECOVERY_FIXTURE
/* Same-process crypto fixture only: prepare a sealed/unloaded receipt before
 * invoking the worker's recovery branch. No cross-process wrapping-key recovery
 * is claimed by this acceptance test. */
static int load_recovery(struct imortal_worker_recovery *out,void *context){
    struct fixture *f=context;int saved=failure_mode;failure_mode=0;
    struct imortal_engine_operation key={.action=IMORTAL_ENROLL,.purpose=IMORTAL_RECEIPT};
    memset(key.scope_digest,0xee,32);memset(key.authorization_digest,0xaa,32);id(&key,++operation_counter);
    unsigned char public_key[32];
    if(imortal_ed25519_generate(&key,key.key_ref,public_key))return 0;
    hash(public_key,32,key.public_key_digest);
    struct imortal_worker_storage_plan plan={0};
    if(plan_fixture(IMORTAL_WORKER_SEAL_PLAN,key,&plan,f)!=1||
       imortal_sealed_persist_and_forget(recovery_directory,&plan.seal,plan.revision,0,
         plan.previous_digest,commit_fixture,f)!=IMORTAL_LIFECYCLE_COMPLETE)return 0;
    out->protocol_version=1;memset(out->engine_binding,0xee,32);memcpy(out->receipt_public_key,public_key,32);
    out->receipt_restore=key;out->receipt_restore.action=IMORTAL_RESTORE;id(&out->receipt_restore,++operation_counter);
    memcpy(out->receipt_restore.message_digest,f->current_blob,32);failure_mode=saved;
    recovery_records[0]=f->record;failure_mode=0;
    key.action=IMORTAL_ENROLL;key.purpose=IMORTAL_SOLANA;memset(key.key_ref,0,32);
    memset(key.public_key_digest,0,32);memset(key.message_digest,0,32);id(&key,++operation_counter);
    char account[65],device[65],wallet[65],network[65],scope[512];
    memset(account,'a',64);account[64]=0;memset(device,'b',64);device[64]=0;
    memset(wallet,'c',64);wallet[64]=0;memset(network,'d',64);network[64]=0;
    int size=snprintf(scope,sizeof(scope),"{\"account_ref\":\"%s\",\"device_ref\":\"%s\",\"key_ref\":\"%s\",\"network_ref\":\"%s\",\"protocol\":\"imortal-tee-solana-key-v1\",\"revision\":1}",account,device,wallet,network);
    assert(size>0&&(size_t)size<sizeof(scope));hash(scope,(size_t)size,key.scope_digest);
    if(imortal_ed25519_generate(&key,key.key_ref,public_key))return 0;
    hash(public_key,32,key.public_key_digest);memset(&plan,0,sizeof(plan));
    if(plan_fixture(IMORTAL_WORKER_SEAL_PLAN,key,&plan,f)!=1||
       imortal_sealed_persist_and_forget(recovery_directory,&plan.seal,plan.revision,0,
         plan.previous_digest,commit_fixture,f)!=IMORTAL_LIFECYCLE_COMPLETE)return 0;
    recovery_records[1]=f->record;out->count=1;out->keys[0].restore=key;
    out->keys[0].restore.action=IMORTAL_RESTORE;id(&out->keys[0].restore,++operation_counter);
    memcpy(out->keys[0].restore.message_digest,f->current_blob,32);
    memset(out->keys[0].reference_envelope_digest,0x88,32);failure_mode=saved;
    loaded_snapshot=out;
    if(saved==9||saved==10){ /* Public test manifest only; never a seed, DEK or master. */
        unsigned char public_manifest[128];memcpy(public_manifest,key.key_ref,32);
        memcpy(public_manifest+32,public_key,32);memcpy(public_manifest+64,out->receipt_public_key,32);
        memcpy(public_manifest+96,out->keys[0].reference_envelope_digest,32);
        assert(send(recovery_manifest_channel,public_manifest,sizeof(public_manifest),MSG_NOSIGNAL)==(ssize_t)sizeof(public_manifest));
    }
    if(saved==1)return 0;
    if(saved==2)out->protocol_version=2;
    if(saved==3)out->count=16;
    if(saved==4)out->receipt_public_key[0]^=1;
    if(saved==5)out->engine_binding[0]^=1;
    if(saved==7)out->receipt_restore.message_digest[0]^=1;
    return 1;
}
static int registry_current(struct imortal_worker_recovery snapshot,void *context){
    (void)snapshot;(void)context;registry_checks++;
    if(failure_mode==10&&loaded_snapshot){loaded_snapshot->count=16;loaded_snapshot->receipt_public_key[0]^=1;}
    return failure_mode!=6 && !(failure_mode==8&&registry_checks>=2);
}
#endif
int main(int argc,char **argv){
    prepare_filesystem_probe();
    if(argc!=2&&argc!=3)return 2;
    if(argc==3){failure_mode=atoi(argv[2]);if(failure_mode<1||failure_mode>12)return 2;}
    char *end=NULL;long descriptor=strtol(argv[1],&end,10);
    if(!end||*end||descriptor<3||descriptor>1024)return 2;
    struct ucred peer;socklen_t size=sizeof(peer);
    if(getsockopt((int)descriptor,SOL_SOCKET,SO_PEERCRED,&peer,&size))return 2;
    /* Disposable fixture only: storage belongs to the builder's private
     * executable directory. Its parent removes the empty directory after this
     * confined process exits; no parent-directory delete right is granted. */
    char path[4096];ssize_t path_length=readlink("/proc/self/exe",path,sizeof(path)-1);
    if(path_length<=0 || (size_t)path_length>=sizeof(path)-1)return 2;
    path[path_length]=0;char *slash=strrchr(path,'/');
    if(!slash || (size_t)(slash-path)+sizeof("/protected-storage-XXXXXX")>sizeof(path))return 2;
    memcpy(slash,"/protected-storage-XXXXXX",sizeof("/protected-storage-XXXXXX"));
    if(!mkdtemp(path))return 2;
    int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);if(directory<0)return 2;
    struct fixture f={.allowed=1};struct imortal_worker_config config={.client_pid=peer.pid,.client_uid=peer.uid};
    memset(config.engine_binding,0xee,32);memset(config.bootstrap_operation,0xbb,32);memset(config.bootstrap_authorization,0xaa,32);
    struct imortal_worker_storage storage={.directory=directory,.wrap=wrap,.unwrap=unwrap,.dek_context=&f,
        .current=record_current,.record_context=&f,.commit=commit_fixture,.plan=plan_fixture,.lifecycle_context=&f,
        .reference_registry=reference_registry_fixture,.reference_context=&f};
    memcpy(storage.policy.engine_binding,config.engine_binding,32);
    memset(storage.policy.release_policy,0x22,32);memset(storage.policy.wrapping_key_version,0x33,32);
#ifndef IMORTAL_RECOVERY_FIXTURE
    if(failure_mode==1)storage.commit=NULL;
    if(failure_mode==2)storage.policy.engine_binding[0]^=1;
    if(failure_mode==9)storage.reference_registry=NULL;
    int result=imortal_ed25519_worker_run_protected((int)descriptor,&config,confined_current,&f,&storage);
#else
    recovery_directory=directory;recovery_manifest_channel=(int)descriptor;
    storage.current=recovery_record_current;
    int result=imortal_ed25519_worker_run_recovered((int)descriptor,&config,recovery_authority,&f,&storage,
        load_recovery,registry_current,&f);
#endif
    if(f.master&&imortal_guarded_free(f.master,32))result=-1;
    /* All fixture records and the directory are removed by the unconfined
     * owning builder after this child exits. No post-guard dup/cleanup syscall
     * is admitted merely to accommodate this software fixture. */
    close(directory);
    return result==0?0:2;
}
