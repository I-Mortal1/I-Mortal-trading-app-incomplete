#define _GNU_SOURCE
#include "ed25519_core.h"
#include "runtime_guard.h"
#include "test_mlock_denial.h"
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>

struct policy { int allowed, revoke_consume, fail_finish, reenter, mutate; unsigned consumes; };
static unsigned char message[] = "native-ed25519-software-test-only";
static const unsigned char original[] = "native-ed25519-software-test-only";
static int authority(enum imortal_engine_phase phase, struct imortal_engine_operation op, void *context) {
    struct policy *p = context;
    if (!p->allowed) return 0;
    if (phase == IMORTAL_CONSUME) {
        ++p->consumes;
        if (p->revoke_consume) p->allowed = 0;
        if (p->mutate) message[0] ^= 1;
    }
    if (p->reenter && phase == IMORTAL_CHECK) {
        unsigned char signature[64];
        assert(imortal_ed25519_sign(&op, original, sizeof(original)-1, signature) == -1);
    }
    return !(phase == IMORTAL_FINISH && p->fail_finish);
}
static void hash(const unsigned char *value, size_t length, unsigned char output[32]) {
    size_t actual = 0;
    assert(EVP_Q_digest(NULL, "SHA256", "provider=default", value, length, output, &actual) == 1 && actual == 32);
}
static void identifier(struct imortal_engine_operation *op, unsigned value) {
    memset(op->operation_id, 0, 32);
    op->operation_id[30] = (unsigned char)(value >> 8); op->operation_id[31] = (unsigned char)value;
}
static int zeros(const unsigned char *value, size_t length) {
    for (size_t i = 0; i < length; ++i) if (value[i]) return 0;
    return 1;
}
static void print_hex(const unsigned char *value, size_t length) {
    for (size_t i = 0; i < length; ++i) printf("%02x", value[i]);
}
int main(int argc, char **argv) {
    struct policy policy = {1,0,0,0,0,0};
    assert(imortal_ed25519_init(authority, &policy) == -1); /* guard mandatory */
    if (argc == 2 && strcmp(argv[1], "deny-lock") == 0) {
        struct rlimit limit = {0,0}; assert(setrlimit(RLIMIT_MEMLOCK, &limit) == 0);
        assert(imortal_runtime_guard_init() == -1);
        assert(imortal_ed25519_init(authority, &policy) == -1);
        puts("native-key-core-denied-without-memory-locking"); return 0;
    }
    assert(imortal_runtime_guard_init() == 0);
    assert(imortal_ed25519_init(NULL, NULL) == -1);
    assert(imortal_ed25519_init(authority, &policy) == 0);
    struct imortal_engine_operation enroll = {.action=IMORTAL_ENROLL,.purpose=IMORTAL_SOLANA};
    memset(enroll.scope_digest, 0x31, 32); memset(enroll.authorization_digest, 0x41, 32); identifier(&enroll,1);
    unsigned char reference[32], pub[32], signature[64];
    policy.allowed=0;
    assert(imortal_ed25519_generate(&enroll,reference,pub) == -1);
    assert(zeros(reference,32) && zeros(pub,32) && policy.consumes==0);
    policy.allowed=1;
    assert(imortal_ed25519_generate(&enroll,reference,pub) == 0);
    struct imortal_engine_operation unsupported=enroll;unsupported.action=IMORTAL_SEAL;
    unsigned char unopened[IMORTAL_SEALED_MAX];size_t unopened_length=999;
    assert(imortal_ed25519_seal(&unsupported,1,unopened,&unopened_length)==-1 && unopened_length==0 && zeros(unopened,sizeof(unopened)));
    if (argc==2 && strcmp(argv[1],"key-capacity")==0) {
        unsigned char another_ref[32], another_pub[32];
        for (unsigned i=1;i<16;++i) {identifier(&enroll,100+i);assert(imortal_ed25519_generate(&enroll,another_ref,another_pub)==0);}
        unsigned consumed=policy.consumes;identifier(&enroll,200);
        assert(imortal_ed25519_generate(&enroll,another_ref,another_pub)==-1 && zeros(another_ref,32) && zeros(another_pub,32));
        assert(consumed==policy.consumes);assert(imortal_ed25519_close()==0);
        puts("native-key-capacity-denied-without-eviction");return 0;
    }
    struct imortal_engine_operation op=enroll; op.action=IMORTAL_SIGN; identifier(&op,2);
    memcpy(op.key_ref,reference,32); hash(pub,32,op.public_key_digest); hash(original,sizeof(original)-1,op.message_digest);
    if (argc==2 && strcmp(argv[1],"operation-capacity")==0) {
        for(unsigned i=0;i<255;++i) {identifier(&op,1000+i);assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==0);}
        unsigned consumed=policy.consumes;identifier(&op,2000);
        assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==-1 && zeros(signature,64));
        assert(policy.consumes==consumed);identifier(&op,1000);
        assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==-1 && zeros(signature,64));
        assert(imortal_ed25519_close()==0);puts("native-operation-capacity-denied-without-replay-eviction");return 0;
    }
    policy.reenter=1;
    assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature) == 0);
    policy.reenter=0;
    unsigned char expected[64]; memcpy(expected,signature,64);
    assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature) == -1 && zeros(signature,64));
    identifier(&op,3); policy.mutate=1;
    assert(imortal_ed25519_sign(&op,message,sizeof(message)-1,signature) == 0);
    assert(memcmp(expected,signature,64)==0); /* copied before callback mutation */
    policy.mutate=0; memcpy(message,original,sizeof(message));
    unsigned before=policy.consumes;
    for (unsigned field=0; field<5; ++field) {
        struct imortal_engine_operation bad=op; identifier(&bad,10+field);
        if (field==0) bad.purpose=IMORTAL_ROBINHOOD;
        if (field==1) bad.scope_digest[0]^=1;
        if (field==2) bad.key_ref[0]^=1;
        if (field==3) bad.message_digest[0]^=1;
        if (field==4) bad.public_key_digest[0]^=1;
        assert(imortal_ed25519_sign(&bad,original,sizeof(original)-1,signature)==-1 && zeros(signature,64));
    }
    assert(policy.consumes==before);
    identifier(&op,20); policy.revoke_consume=1;
    assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==-1 && zeros(signature,64));
    policy.revoke_consume=0; policy.allowed=1; before=policy.consumes;
    assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==-1 && policy.consumes==before);
    identifier(&op,21); policy.fail_finish=1;
    assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==-1 && zeros(signature,64));
    policy.fail_finish=0; before=policy.consumes;
    assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==-1 && policy.consumes==before);
    assert(imortal_ed25519_sign(&op,NULL,1,signature)==-1);
    assert(imortal_ed25519_sign(&op,original,0,signature)==-1);
    assert(imortal_ed25519_sign(&op,original,1233,signature)==-1);
    /* A fresh independent operation succeeds, signing the original bytes. */
    identifier(&op,22);
    assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==0);
    assert(memcmp(expected,signature,64)==0);
    size_t secure_before=CRYPTO_secure_used();policy.fail_finish=1;identifier(&enroll,30);
    unsigned char uncertain_ref[32],uncertain_pub[32];
    assert(imortal_ed25519_generate(&enroll,uncertain_ref,uncertain_pub)==-1 && zeros(uncertain_ref,32) && zeros(uncertain_pub,32));
    assert(CRYPTO_secure_used()==secure_before);policy.fail_finish=0;before=policy.consumes;
    assert(imortal_ed25519_generate(&enroll,uncertain_ref,uncertain_pub)==-1 && policy.consumes==before);
    if (argc==2 && strcmp(argv[1],"lose-lock")==0) {
        inject_mlock_denial();identifier(&op,31);
        assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==-1 && zeros(signature,64));
        assert(imortal_ed25519_close()==0);puts("guard-loss-denied-and-owned-native-keys-cleared");return 0;
    }
    printf("{\"scope\":\"ephemeral-native-ed25519-software-only\",\"public_key_hex\":\"");print_hex(pub,32);
    printf("\",\"message_hex\":\"");print_hex(original,sizeof(original)-1);
    printf("\",\"signature_hex\":\"");print_hex(signature,64);
    puts("\",\"ephemeral_test_keys_created\":true,\"hardware_acceptance\":false,\"live_signing_enabled\":false}");
    assert(imortal_ed25519_close()==0);
    assert(imortal_ed25519_sign(&op,original,sizeof(original)-1,signature)==-1 && zeros(signature,64));
    assert(imortal_ed25519_init(authority,&policy)==-1);
    return 0;
}
