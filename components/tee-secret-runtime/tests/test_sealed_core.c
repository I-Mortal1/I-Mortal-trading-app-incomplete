#define _GNU_SOURCE
#include "../ed25519_core.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>
#ifdef IMORTAL_STORE_ACCEPTANCE
#include "../sealed_store.h"
#include <fcntl.h>
#endif

/* Software protected-provider fixture only. Random wrapping master and test
 * wallet keys stay in this guarded native process, never in files or Python. */
struct fixture { unsigned char *master;int allowed,mode;unsigned wraps,unwraps;unsigned char current_blob[32]; int record_enabled; unsigned record_calls,deny_record_after; struct imortal_committed_record record; };
static void hash(const void *data,size_t length,unsigned char out[32]){size_t size=0;assert(EVP_Q_digest(NULL,"SHA256","provider=default",data,length,out,&size)==1 && size==32);}
static int current(enum imortal_engine_phase phase,struct imortal_engine_operation op,void *context){
    (void)phase;struct fixture *f=context;
    if(!f->allowed)return 0;
    if(op.action==IMORTAL_RESTORE && memcmp(op.message_digest,f->current_blob,32))return 0;
    if(f->mode==4 && op.action==IMORTAL_SEAL && phase==IMORTAL_FINISH)return 0;
    return 1;
}
/* Test-only independent record fixture. No production accepting provider. */
static int record_current(struct imortal_committed_record q,void *context){
    struct fixture *f=context;f->record_calls++;
    if(!f->record_enabled || (f->deny_record_after && f->record_calls>=f->deny_record_after) ||
       (q.action!=IMORTAL_FORGET && q.action!=IMORTAL_RESTORE))return 0;
    return q.purpose==f->record.purpose && q.revision==f->record.revision &&
        !memcmp(q.scope_digest,f->record.scope_digest,32) && !memcmp(q.key_ref,f->record.key_ref,32) &&
        !memcmp(q.public_key_digest,f->record.public_key_digest,32) && !memcmp(q.envelope_digest,f->record.envelope_digest,32) &&
        !memcmp(&q.policy,&f->record.policy,sizeof(q.policy));
}
static void approve_record(const struct imortal_engine_operation *op,const unsigned char *blob,size_t length,struct fixture *f){
    memset(&f->record,0,sizeof(f->record));f->record.purpose=op->purpose;
    for(unsigned i=0;i<8;i++)f->record.revision=(f->record.revision<<8)|blob[204+i];
    memcpy(f->record.scope_digest,blob+12,32);memcpy(f->record.key_ref,blob+44,32);
    hash(blob+76,32,f->record.public_key_digest);hash(blob,length,f->record.envelope_digest);
    memcpy(f->record.policy.engine_binding,blob+108,32);memcpy(f->record.policy.release_policy,blob+140,32);
    memcpy(f->record.policy.wrapping_key_version,blob+172,32);f->record_enabled=1;
}
static int fixture_cipher(int encrypt,const unsigned char master[32],const unsigned char nonce[12],const unsigned char aad[212],const unsigned char input[32],unsigned char output[32],unsigned char tag[16]){
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();assert(ctx);int n=0,final=0,result=-1;
    if(EVP_CipherInit_ex2(ctx,EVP_aes_256_gcm(),master,nonce,encrypt,NULL)!=1 || EVP_CipherUpdate(ctx,NULL,&n,aad,212)!=1 ||
       (!encrypt && EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_SET_TAG,16,tag)!=1) || EVP_CipherUpdate(ctx,output,&n,input,32)!=1 || n!=32 || EVP_CipherFinal_ex(ctx,output+32,&final)!=1 || final!=0 ||
       (encrypt && EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,16,tag)!=1))goto done;
    result=1;
done:EVP_CIPHER_CTX_free(ctx);return result;
}
static int wrap(const unsigned char dek[32],const unsigned char aad[212],unsigned char output[4096],size_t *length,void *context){
    struct fixture *f=context;++f->wraps;
    if(!f->allowed || *length<60)return 0;
    if(f->mode==1){memset(output,0x55,60);memcpy(output+8,dek,32);*length=60;return 1;}
    if(f->mode==2){*length=4097;return 1;}
    if(f->mode==3){f->allowed=0;return 0;}
    if(f->mode==5){((unsigned char*)aad)[0]^=1;return 1;}
    assert(getrandom(output,12,0)==12);*length=60;
    return fixture_cipher(1,f->master,output,aad,dek,output+12,output+44);
}
static int unwrap(const unsigned char *wrapped,size_t length,const unsigned char aad[212],unsigned char dek[32],void *context){
    struct fixture *f=context;++f->unwraps;
    if(!f->allowed || length!=60)return 0;
    unsigned char tag[16];memcpy(tag,wrapped+44,16);
    int result=fixture_cipher(0,f->master,wrapped,aad,wrapped+12,dek,tag);
    if(result==1 && f->mode==6)f->allowed=0;
    if(result==1 && f->mode==7)((unsigned char*)wrapped)[0]^=1;
    return result;
}
static void id(struct imortal_engine_operation *op,unsigned value){memset(op->operation_id,0,32);op->operation_id[30]=(unsigned char)(value>>8);op->operation_id[31]=(unsigned char)value;}
static int zero(const unsigned char *p,size_t size){for(size_t i=0;i<size;++i)if(p[i])return 0;return 1;}
static void seal_op(struct imortal_engine_operation *op,uint64_t revision,unsigned value){unsigned char aad[212];op->action=IMORTAL_SEAL;id(op,value);assert(imortal_ed25519_seal_aad(op,revision,aad)==0);hash(aad,212,op->message_digest);}
static void restore_op(struct imortal_engine_operation *op,const unsigned char *blob,size_t length,unsigned value,struct fixture *f){op->action=IMORTAL_RESTORE;id(op,value);hash(blob,length,op->message_digest);memcpy(f->current_blob,op->message_digest,32);approve_record(op,blob,length,f);}
static void forget(struct imortal_engine_operation *op,const unsigned char *blob,size_t length,unsigned value,struct fixture *f){op->action=IMORTAL_FORGET;id(op,value);hash(blob,length,op->message_digest);approve_record(op,blob,length,f);assert(imortal_ed25519_forget(op)==0);}

int main(void){
    assert(imortal_runtime_guard_init()==0);struct fixture f={.allowed=1};
    assert(imortal_ed25519_init(current,&f)==0);
    struct imortal_storage_policy policy;memset(policy.engine_binding,0x11,32);memset(policy.release_policy,0x22,32);memset(policy.wrapping_key_version,0x33,32);
    assert(imortal_ed25519_storage_configure(&policy,NULL,unwrap,&f,record_current,&f)==-1);
    assert(imortal_ed25519_storage_configure(&policy,wrap,NULL,&f,record_current,&f)==-1);
    assert(imortal_ed25519_storage_configure(&policy,wrap,unwrap,&f,NULL,&f)==-1);
    f.master=imortal_guarded_alloc(32);assert(f.master && getrandom(f.master,32,0)==32);
    assert(imortal_ed25519_storage_configure(&policy,wrap,unwrap,&f,record_current,&f)==0);
    assert(imortal_ed25519_storage_configure(&policy,wrap,unwrap,&f,record_current,&f)==-1);
    struct imortal_engine_operation op={.action=IMORTAL_ENROLL,.purpose=IMORTAL_SOLANA};
    memset(op.scope_digest,0x44,32);memset(op.authorization_digest,0x55,32);id(&op,1);
    unsigned char ref[32],pub[32],signature[64],expected[64];
    assert(imortal_ed25519_generate(&op,ref,pub)==0);memcpy(op.key_ref,ref,32);hash(pub,32,op.public_key_digest);
    static const unsigned char message[]="native-sealed-recovery-software-test-only";
    op.action=IMORTAL_SIGN;id(&op,2);hash(message,sizeof(message)-1,op.message_digest);
    assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,expected)==0);
    unsigned char blob[IMORTAL_SEALED_MAX],older[IMORTAL_SEALED_MAX],bad[IMORTAL_SEALED_MAX];size_t length=0,old_length=0;
    seal_op(&op,1,3);assert(imortal_ed25519_seal(&op,1,blob,&length)==0 && length==336);memcpy(older,blob,length);old_length=length;
    /* Only ciphertext can be persisted; no wallet seed or wrapping master is written. */
#ifdef IMORTAL_STORE_ACCEPTANCE
    char path[]="/var/tmp/imortal-sealed-envelope-store-XXXXXX",record[65];
    unsigned char stored_digest[32];size_t read_length=0;
    assert(mkdtemp(path));int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(directory>=0);
    hash(blob,length,stored_digest);
    assert(imortal_sealed_publish(directory,stored_digest,blob,length)==IMORTAL_STORE_DURABLE);
    close(directory);directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(directory>=0);
    memset(blob,0,sizeof(blob));
    assert(imortal_sealed_read(directory,stored_digest,blob,&read_length)&&read_length==length);
    for(unsigned i=0;i<32;i++)snprintf(record+2*i,3,"%02x",stored_digest[i]);
    assert(!unlinkat(directory,record,0));assert(!fsync(directory));close(directory);assert(!rmdir(path));
#else
    char path[]="/var/tmp/imortal-sealed-ciphertext-test-XXXXXX";int descriptor=mkstemp(path);assert(descriptor>=0);
    assert(unlink(path)==0);FILE *file=fdopen(descriptor,"w+b");assert(file);
    assert(fwrite(blob,1,length,file)==length);assert(fflush(file)==0 && fsync(fileno(file))==0);
    rewind(file);memset(blob,0,sizeof(blob));assert(fread(blob,1,length,file)==length);assert(fclose(file)==0);
#endif
    op.action=IMORTAL_FORGET;id(&op,104);hash(blob,length,op.message_digest);
    f.record_enabled=0;assert(imortal_ed25519_forget(&op)==-1);
    approve_record(&op,blob,length,&f);id(&op,111);f.record_calls=0;f.deny_record_after=2;
    assert(imortal_ed25519_forget(&op)==-1);f.deny_record_after=0;
    op.action=IMORTAL_SIGN;id(&op,105);hash(message,sizeof(message)-1,op.message_digest);
    assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,signature)==0); /* denial preserves key */
    forget(&op,blob,length,4,&f);
    op.action=IMORTAL_SIGN;id(&op,5);hash(message,sizeof(message)-1,op.message_digest);assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,signature)==-1 && zero(signature,64));
    restore_op(&op,blob,length,106,&f);f.record_enabled=0;unsigned before_release=f.unwraps;
    assert(imortal_ed25519_restore(&op,blob,length)==-1 && f.unwraps==before_release);
    restore_op(&op,blob,length,107,&f);f.record.revision++;
    assert(imortal_ed25519_restore(&op,blob,length)==-1 && f.unwraps==before_release);
    restore_op(&op,blob,length,108,&f);f.record.policy.release_policy[0]^=1;
    assert(imortal_ed25519_restore(&op,blob,length)==-1 && f.unwraps==before_release);
    restore_op(&op,blob,length,109,&f);f.record_calls=0;f.deny_record_after=2;
    assert(imortal_ed25519_restore(&op,blob,length)==-1 && f.unwraps==before_release);
    restore_op(&op,blob,length,110,&f);f.record_calls=0;f.deny_record_after=3;
    assert(imortal_ed25519_restore(&op,blob,length)==-1 && f.unwraps==before_release+1);
    restore_op(&op,blob,length,112,&f);f.record_calls=0;f.deny_record_after=4;
    assert(imortal_ed25519_restore(&op,blob,length)==-1 && f.unwraps==before_release+2);
    f.deny_record_after=0;
    restore_op(&op,blob,length,6,&f);assert(imortal_ed25519_restore(&op,blob,length)==0);
    op.action=IMORTAL_SIGN;id(&op,7);hash(message,sizeof(message)-1,op.message_digest);assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,signature)==0 && memcmp(signature,expected,64)==0);
    /* A duplicate restore must not erase the already loaded key. */
    restore_op(&op,blob,length,8,&f);assert(imortal_ed25519_restore(&op,blob,length)==-1);
    op.action=IMORTAL_SIGN;id(&op,9);hash(message,sizeof(message)-1,op.message_digest);assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,signature)==0);
    seal_op(&op,2,10);assert(imortal_ed25519_seal(&op,2,blob,&length)==0);forget(&op,blob,length,11,&f);
    unsigned released=f.unwraps;
    restore_op(&op,older,old_length,12,&f);assert(imortal_ed25519_restore(&op,older,old_length)==-1 && f.unwraps==released);
    /* Native metadata binding rejects before release; authenticated body tamper
     * also fails when this SOFTWARE authority is deliberately made permissive. */
    const size_t offsets[]={0,8,12,44,76,108,140,172,204,212,228,260,276};
    for(size_t i=0;i<sizeof(offsets)/sizeof(offsets[0]);++i){
        memcpy(bad,blob,length);bad[offsets[i]]^=1;restore_op(&op,bad,length,20+(unsigned)i,&f);
        if(offsets[i]==204)hash(blob,length,f.current_blob); /* current root rejects uncommitted revision */
        assert(imortal_ed25519_restore(&op,bad,length)==-1);
    }
    restore_op(&op,blob,length,50,&f);f.allowed=0;released=f.unwraps;assert(imortal_ed25519_restore(&op,blob,length)==-1 && f.unwraps==released);f.allowed=1;
    restore_op(&op,blob,length,51,&f);assert(imortal_ed25519_restore(&op,blob,length)==0);
    /* A plaintext/oversize wrapper is rejected before any envelope is returned;
     * revisions/operations stay burned instead of being silently retried. */
    for(int mode=1;mode<=2;++mode){
        f.mode=mode;seal_op(&op,(uint64_t)(2+mode),60+(unsigned)mode);
        size_t output_length=999;assert(imortal_ed25519_seal(&op,(uint64_t)(2+mode),bad,&output_length)==-1 && output_length==0 && zero(bad,sizeof(bad)));
        unsigned calls=f.wraps;id(&op,70+(unsigned)mode);assert(imortal_ed25519_seal(&op,(uint64_t)(2+mode),bad,&output_length)==-1 && f.wraps==calls);
    }
    f.mode=0;seal_op(&op,5,80);assert(imortal_ed25519_seal(&op,5,blob,&length)==0);
    forget(&op,blob,length,81,&f);restore_op(&op,blob,length,82,&f);assert(imortal_ed25519_restore(&op,blob,length)==0);
    op.action=IMORTAL_SIGN;id(&op,83);hash(message,sizeof(message)-1,op.message_digest);assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,signature)==0 && memcmp(expected,signature,64)==0);
    f.mode=4;seal_op(&op,6,90);size_t withheld=123;
    assert(imortal_ed25519_seal(&op,6,bad,&withheld)==-1 && withheld==0 && zero(bad,sizeof(bad)));
    f.mode=0;op.action=IMORTAL_FORGET;id(&op,91);hash(blob,length,op.message_digest);
    assert(imortal_ed25519_forget(&op)==-1); /* uncertain newer seal is not refunded */
    f.mode=5;seal_op(&op,7,92);
    assert(imortal_ed25519_seal(&op,7,bad,&withheld)==-1 && withheld==0 && zero(bad,sizeof(bad)));
    f.mode=3;seal_op(&op,8,93);
    assert(imortal_ed25519_seal(&op,8,bad,&withheld)==-1 && withheld==0 && zero(bad,sizeof(bad)));
    f.mode=0;f.allowed=1;seal_op(&op,9,94);assert(imortal_ed25519_seal(&op,9,blob,&length)==0);
    forget(&op,blob,length,95,&f);restore_op(&op,blob,length,96,&f);assert(imortal_ed25519_restore(&op,blob,length)==0);
    forget(&op,blob,length,97,&f);f.mode=6;restore_op(&op,blob,length,98,&f);
    assert(imortal_ed25519_restore(&op,blob,length)==-1);
    f.mode=0;f.allowed=1;restore_op(&op,blob,length,99,&f);assert(imortal_ed25519_restore(&op,blob,length)==0);
    forget(&op,blob,length,100,&f);f.mode=7;restore_op(&op,blob,length,101,&f);
    assert(imortal_ed25519_restore(&op,blob,length)==-1);
    f.mode=0;restore_op(&op,blob,length,102,&f);assert(imortal_ed25519_restore(&op,blob,length)==0);
    op.action=IMORTAL_SIGN;id(&op,103);hash(message,sizeof(message)-1,op.message_digest);
    assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,signature)==0 && memcmp(signature,expected,64)==0);
    assert(imortal_ed25519_close()==0);assert(imortal_guarded_free(f.master,32)==0);
    puts("native-sealed-codec-recovery-tamper-revocation-and-rollback-tests-pass-no-production-provider");return 0;
}
