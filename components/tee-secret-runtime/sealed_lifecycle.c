#include "sealed_lifecycle.h"
#include "runtime_guard.h"
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <string.h>
static int nonzero(const unsigned char bytes[32]) {
    unsigned value=0;for(unsigned i=0;i<32;i++)value|=bytes[i];return value!=0;
}
int imortal_sealed_persist_and_forget(int dir,
    const struct imortal_engine_operation *input,uint64_t revision,
    uint64_t previous_revision,const unsigned char previous_digest[32],
    imortal_record_commit commit,void *context) {
    if(!input||!commit||!previous_digest||input->action!=IMORTAL_SEAL||
       !revision||revision==UINT64_MAX||revision<=previous_revision||
       (!!previous_revision!=!!nonzero(previous_digest))||imortal_runtime_guard_check()!=0)
        return IMORTAL_LIFECYCLE_DENIED;
    struct imortal_engine_operation seal=*input,forget={0};
    struct imortal_record_commit_request request={0};
    unsigned char blob[IMORTAL_SEALED_MAX],digest[32];size_t length=0;
    request.protocol_version=1;request.previous_revision=previous_revision;
    memcpy(request.previous_envelope_digest,previous_digest,32);request.seal_operation=seal;
    if(imortal_ed25519_seal(&seal,revision,blob,&length)!=0)return IMORTAL_LIFECYCLE_DENIED;
    if(!SHA256(blob,length,digest))return IMORTAL_LIFECYCLE_UNCERTAIN;
    /* Before FORGET, failures preserve the key and need explicit reconciliation.
     * An uncertain FORGET may already have unloaded it. No commit is attempted
     * unless publication is durable. */
    if(imortal_sealed_publish(dir,digest,blob,length)!=IMORTAL_STORE_DURABLE)
        return IMORTAL_LIFECYCLE_UNCERTAIN;
    request.next.action=IMORTAL_FORGET;request.next.purpose=seal.purpose;
    request.next.revision=revision;memcpy(request.next.scope_digest,seal.scope_digest,32);
    memcpy(request.next.key_ref,seal.key_ref,32);memcpy(request.next.public_key_digest,seal.public_key_digest,32);
    memcpy(request.next.envelope_digest,digest,32);
    memcpy(request.next.policy.engine_binding,blob+108,32);
    memcpy(request.next.policy.release_policy,blob+140,32);
    memcpy(request.next.policy.wrapping_key_version,blob+172,32);
    if(imortal_runtime_guard_check()!=0 || commit(request,&forget,context)!=1 ||
       imortal_runtime_guard_check()!=0)return IMORTAL_LIFECYCLE_UNCERTAIN;
    if(forget.action!=IMORTAL_FORGET||forget.purpose!=seal.purpose||
       !nonzero(forget.operation_id)||!nonzero(forget.authorization_digest)||
       !CRYPTO_memcmp(forget.operation_id,seal.operation_id,32)||
       CRYPTO_memcmp(forget.scope_digest,seal.scope_digest,32)||
       CRYPTO_memcmp(forget.key_ref,seal.key_ref,32)||
       CRYPTO_memcmp(forget.public_key_digest,seal.public_key_digest,32)||
       CRYPTO_memcmp(forget.message_digest,digest,32))return IMORTAL_LIFECYCLE_UNCERTAIN;
    if(imortal_ed25519_forget(&forget)!=0)return IMORTAL_LIFECYCLE_UNCERTAIN;
    return IMORTAL_LIFECYCLE_COMPLETE;
}
int imortal_sealed_restore_record(int dir,const struct imortal_engine_operation *input) {
    if(!input||input->action!=IMORTAL_RESTORE||imortal_runtime_guard_check()!=0)
        return IMORTAL_LIFECYCLE_DENIED;
    struct imortal_engine_operation op=*input;
    unsigned char blob[IMORTAL_SEALED_MAX];size_t length=0;
    int status=imortal_sealed_confirm(dir,op.message_digest,blob,&length);
    if(status==IMORTAL_STORE_UNCERTAIN)return IMORTAL_LIFECYCLE_UNCERTAIN;
    if(status!=IMORTAL_STORE_DURABLE)return IMORTAL_LIFECYCLE_DENIED;
    return imortal_ed25519_restore(&op,blob,length)==0 ?
        IMORTAL_LIFECYCLE_COMPLETE:IMORTAL_LIFECYCLE_DENIED;
}
