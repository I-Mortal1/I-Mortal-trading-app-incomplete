#include "ed25519_core.h"
#include "treasury_jit_gate.h"
#include "runtime_guard.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <string.h>

/* I_Mortal legacy software engine: NOT accepted nonexportable hardware custody.
 * Historical key generation/serialization code remains behind migration denial.
 * Do not enable it by changing the JIT gate; production requires a reviewed
 * hardware execution-key replacement and complete independent acceptance. */
struct key_slot {
    EVP_PKEY *key;
    unsigned purpose;
    unsigned char reference[32], public_key[32], scope[32];
    int allocated, sealed_ready;
    uint64_t attempted_revision, sealed_revision;
    unsigned char sealed_digest[32];
};
static struct key_slot keys[16];
static unsigned char burned[256][32];
static size_t burned_count;
static OSSL_LIB_CTX *library;
static OSSL_PROVIDER *provider;
static imortal_engine_authority authorize;
static void *authority_context;
static int state, busy;
static struct imortal_storage_policy storage_policy;
static imortal_dek_wrap wrap_dek;
static imortal_dek_unwrap unwrap_dek;
static void *storage_context;
static imortal_record_current committed_record;
static void *record_context;

static int nonzero(const unsigned char value[32]) {
    static const unsigned char zero[32];
    return CRYPTO_memcmp(value, zero, 32) != 0;
}
static size_t message_limit(unsigned purpose) {
    switch (purpose) {
        case IMORTAL_SOLANA: return 1232;
        case IMORTAL_ROBINHOOD: return 8192;
        case IMORTAL_RECEIPT: return 4096;
        default: return 0;
    }
}
static int current(enum imortal_engine_phase phase, struct imortal_engine_operation op) {
    if (state != 1 || !authorize || imortal_runtime_guard_check() != 0 ||
        CRYPTO_secure_malloc_initialized() != 1) return -1;
    if (authorize(phase, op, authority_context) != 1 ||
        imortal_runtime_guard_check() != 0) return -1;
    return 0;
}
static int consume(struct imortal_engine_operation op) {
    for (size_t i = 0; i < burned_count; ++i)
        if (CRYPTO_memcmp(burned[i], op.operation_id, 32) == 0) return -1;
    if (burned_count == 256) return -1;
    /* Reserve BEFORE uncertain external consumption; never refund or evict. */
    memcpy(burned[burned_count++], op.operation_id, 32);
    return current(IMORTAL_CONSUME, op);
}
static int digest(const unsigned char *input, size_t length, unsigned char output[32]) {
    size_t actual = 0;
    return EVP_Q_digest(library, "SHA256", "provider=default", input, length,
                        output, &actual) == 1 && actual == 32 ? 0 : -1;
}
static int valid(const struct imortal_engine_operation *op, unsigned action) {
    return op && op->action == action && message_limit(op->purpose) &&
        nonzero(op->operation_id) && nonzero(op->scope_digest) &&
        nonzero(op->authorization_digest);
}

int imortal_ed25519_init(imortal_engine_authority authority, void *context) {
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if (state || !authority || imortal_runtime_guard_check() != 0) return -1;
    state = 3; /* partial initialization is terminal, never a fallback */
    if (OpenSSL_version_num() != OPENSSL_VERSION_NUMBER ||
        OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1 ||
        CRYPTO_secure_malloc_initialized() != 0 ||
        CRYPTO_secure_malloc_init(65536, 32) != 1) return -1;
    library = OSSL_LIB_CTX_new();
    if (!library || !(provider = OSSL_PROVIDER_load(library, "default")) ||
        imortal_runtime_guard_check() != 0) return -1;
    authorize = authority; authority_context = context; state = 1;
    ERR_clear_error(); return 0;
}

int imortal_ed25519_generate(const struct imortal_engine_operation *input,
                            unsigned char key_ref[32], unsigned char public_key[32]) {
    if (key_ref) memset(key_ref, 0, 32);
    if (public_key) memset(public_key, 0, 32);
    if (!key_ref || !public_key) return -1;
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if (state != 1 || busy || !valid(input, IMORTAL_ENROLL)) return -1;
    struct imortal_engine_operation op = *input;
    if (nonzero(op.key_ref) || nonzero(op.public_key_digest) || nonzero(op.message_digest)) return -1;
    size_t slot;
    for (slot = 0; slot < 16 && keys[slot].allocated; ++slot) {}
    if (slot == 16) return -1;
    busy = 1;
    int result = -1; EVP_PKEY_CTX *context = NULL; EVP_PKEY *key = NULL;
    unsigned char reference[32] = {0}, pub[32] = {0}; size_t length = 32;
    if (current(IMORTAL_CHECK, op) != 0 || consume(op) != 0 ||
        current(IMORTAL_CHECK, op) != 0) goto done;
    context = EVP_PKEY_CTX_new_from_name(library, "ED25519", "provider=default");
    if (!context || EVP_PKEY_keygen_init(context) != 1 ||
        EVP_PKEY_generate(context, &key) != 1 || !key ||
        !EVP_PKEY_is_a(key, "ED25519") ||
        !EVP_PKEY_get0_provider(key) ||
        strcmp(OSSL_PROVIDER_get0_name(EVP_PKEY_get0_provider(key)), "default") != 0 ||
        EVP_PKEY_get_raw_public_key(key, pub, &length) != 1 || length != 32 ||
        !nonzero(pub) || RAND_bytes_ex(library, reference, 32, 256) != 1 ||
        !nonzero(reference)) goto done;
    for (size_t i = 0; i < 16; ++i)
        if (keys[i].allocated && CRYPTO_memcmp(keys[i].reference, reference, 32) == 0) goto done;
    memcpy(op.key_ref, reference, 32);
    if (digest(pub, 32, op.public_key_digest) != 0 ||
        current(IMORTAL_CHECK, op) != 0 || current(IMORTAL_FINISH, op) != 0 ||
        current(IMORTAL_CHECK, op) != 0) goto done;
    keys[slot].key = key; key = NULL; keys[slot].purpose = op.purpose; keys[slot].allocated=1;
    memcpy(keys[slot].scope, op.scope_digest, 32);
    memcpy(keys[slot].reference, reference, 32); memcpy(keys[slot].public_key, pub, 32);
    memcpy(key_ref, reference, 32); memcpy(public_key, pub, 32); result = 0;
done:
    EVP_PKEY_free(key); EVP_PKEY_CTX_free(context);
    OPENSSL_cleanse(reference, sizeof(reference)); OPENSSL_cleanse(pub, sizeof(pub));
    ERR_clear_error(); busy = 0; return result;
}

int imortal_ed25519_sign(const struct imortal_engine_operation *input,
                        const unsigned char *message, size_t length,
                        unsigned char signature[64]) {
    if (!signature) return -1;
    memset(signature, 0, 64);
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if (state != 1 || busy || !valid(input, IMORTAL_SIGN) || !message ||
        !length || length > message_limit(input->purpose)) return -1;
    struct imortal_engine_operation op = *input;
    struct key_slot *key = NULL;
    for (size_t i = 0; i < 16; ++i)
        if (keys[i].key && CRYPTO_memcmp(keys[i].reference, op.key_ref, 32) == 0) key = &keys[i];
    if (!key || key->purpose != op.purpose ||
        CRYPTO_memcmp(key->scope, op.scope_digest, 32) != 0) return -1;
    busy = 1; int result = -1; EVP_MD_CTX *context = NULL;
    unsigned char *snapshot = NULL;
    unsigned char hash[32], pubhash[32], temporary[64] = {0}; size_t actual = 64;
    snapshot = imortal_guarded_alloc(length);
    if (!snapshot) goto done;
    memcpy(snapshot, message, length);
    if (imortal_runtime_guard_check() != 0 || digest(snapshot, length, hash) != 0 ||
        digest(key->public_key, 32, pubhash) != 0 ||
        CRYPTO_memcmp(hash, op.message_digest, 32) != 0 ||
        CRYPTO_memcmp(pubhash, op.public_key_digest, 32) != 0 ||
        current(IMORTAL_CHECK, op) != 0 || consume(op) != 0 ||
        current(IMORTAL_CHECK, op) != 0) goto done;
    context = EVP_MD_CTX_new();
    /* Pure one-shot Ed25519, not Ed25519ph or signing a message hash. */
    if (!context || EVP_DigestSignInit_ex(context, NULL, NULL, library,
        "provider=default", key->key, NULL) != 1 ||
        EVP_DigestSign(context, temporary, &actual, snapshot, length) != 1 || actual != 64 ||
        current(IMORTAL_CHECK, op) != 0) goto done;
    if (EVP_MD_CTX_reset(context) != 1 || EVP_DigestVerifyInit_ex(context, NULL, NULL,
        library, "provider=default", key->key, NULL) != 1 ||
        EVP_DigestVerify(context, temporary, 64, snapshot, length) != 1 ||
        current(IMORTAL_FINISH, op) != 0 || current(IMORTAL_CHECK, op) != 0) goto done;
    memcpy(signature, temporary, 64); result = 0;
done:
    if (snapshot && imortal_guarded_free(snapshot, length) != 0) {
        memset(signature, 0, 64); result = -1;
    }
    EVP_MD_CTX_free(context); OPENSSL_cleanse(temporary, sizeof(temporary));
    ERR_clear_error(); busy = 0; return result;
}

int imortal_ed25519_close(void) {
    if (busy || state != 1 || imortal_runtime_guard_owner() != 0) return -1;
    state = 2;
    for (size_t i = 0; i < 16; ++i) { EVP_PKEY_free(keys[i].key); memset(&keys[i], 0, sizeof(keys[i])); }
    OSSL_PROVIDER_unload(provider); provider = NULL;
    OSSL_LIB_CTX_free(library); library = NULL; OPENSSL_thread_stop();
    authorize = NULL; authority_context = NULL; ERR_clear_error();
    wrap_dek=NULL;unwrap_dek=NULL;storage_context=NULL;committed_record=NULL;record_context=NULL;memset(&storage_policy,0,sizeof(storage_policy));
    return CRYPTO_secure_used() == 0 && CRYPTO_secure_malloc_done() == 1 ? 0 : -1;
}

/* Sealed v1: AAD212 || nonce12 || wrapped-length4 || seed-cipher32 || tag16 || wrapped-DEK.
 * Binding/policy/version/revision are public authenticated metadata, never key bytes. */
static void seal_u32(unsigned char *p,uint32_t value){p[0]=(unsigned char)(value>>24);p[1]=(unsigned char)(value>>16);p[2]=(unsigned char)(value>>8);p[3]=(unsigned char)value;}
static uint32_t seal_read32(const unsigned char *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static void seal_u64(unsigned char *p,uint64_t value){for(unsigned i=0;i<8;++i)p[7-i]=(unsigned char)(value>>(8*i));}
static uint64_t seal_read64(const unsigned char *p){uint64_t value=0;for(unsigned i=0;i<8;++i)value=(value<<8)|p[i];return value;}
static struct key_slot *seal_key(const struct imortal_engine_operation *op){
    for(size_t i=0;i<16;++i)if(keys[i].allocated && CRYPTO_memcmp(keys[i].reference,op->key_ref,32)==0 && keys[i].purpose==op->purpose && CRYPTO_memcmp(keys[i].scope,op->scope_digest,32)==0)return &keys[i];
    return NULL;
}
static int seal_public_matches(const struct key_slot *key,const struct imortal_engine_operation *op){
    unsigned char hash[32];return digest(key->public_key,32,hash)==0 && CRYPTO_memcmp(hash,op->public_key_digest,32)==0;
}
int imortal_ed25519_storage_configure(const struct imortal_storage_policy *policy,imortal_dek_wrap wrap,imortal_dek_unwrap unwrap,void *context,imortal_record_current record,void *records){
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if(state!=1 || busy || burned_count || wrap_dek || !policy || !wrap || !unwrap || !record || imortal_runtime_guard_check()!=0 || !nonzero(policy->engine_binding) || !nonzero(policy->release_policy) || !nonzero(policy->wrapping_key_version))return -1;
    storage_policy=*policy;wrap_dek=wrap;unwrap_dek=unwrap;storage_context=context;committed_record=record;record_context=records;return 0;
}
static int record_is_current(struct imortal_engine_operation op,uint64_t revision){
    if(!committed_record || imortal_runtime_guard_check()!=0)return -1;
    struct imortal_committed_record record={0};
    record.action=op.action;record.purpose=op.purpose;record.revision=revision;
    memcpy(record.scope_digest,op.scope_digest,32);memcpy(record.key_ref,op.key_ref,32);
    memcpy(record.public_key_digest,op.public_key_digest,32);memcpy(record.envelope_digest,op.message_digest,32);
    record.policy=storage_policy;
    return committed_record(record,record_context)==1 && imortal_runtime_guard_check()==0 ? 0:-1;
}
int imortal_ed25519_seal_aad(const struct imortal_engine_operation *input,uint64_t revision,unsigned char aad[IMORTAL_SEAL_AAD]){
    if(!aad)return -1;
    memset(aad,0,IMORTAL_SEAL_AAD);
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if(state!=1 || busy || !wrap_dek || !unwrap_dek || !revision || revision==UINT64_MAX || !valid(input,IMORTAL_SEAL) || imortal_runtime_guard_check()!=0)return -1;
    struct key_slot *key=seal_key(input);
    if(!key || !key->key || revision<=key->attempted_revision || !seal_public_matches(key,input))return -1;
    memcpy(aad,"IMSEAL01",8);seal_u32(aad+8,key->purpose);memcpy(aad+12,key->scope,32);memcpy(aad+44,key->reference,32);memcpy(aad+76,key->public_key,32);
    memcpy(aad+108,storage_policy.engine_binding,32);memcpy(aad+140,storage_policy.release_policy,32);memcpy(aad+172,storage_policy.wrapping_key_version,32);seal_u64(aad+204,revision);return 0;
}
static int seal_cipher(int encrypt,const unsigned char dek[32],const unsigned char nonce[12],const unsigned char aad[212],const unsigned char length[4],const unsigned char *wrapped,size_t wrapped_size,const unsigned char input[32],unsigned char output[32],unsigned char tag[16]){
    int result=-1,n=0,final=0;EVP_CIPHER_CTX *context=EVP_CIPHER_CTX_new();EVP_CIPHER *cipher=EVP_CIPHER_fetch(library,"AES-256-GCM","provider=default");
    if(!context || !cipher || EVP_CipherInit_ex2(context,cipher,dek,nonce,encrypt,NULL)!=1 ||
       EVP_CIPHER_CTX_get_iv_length(context)!=12 || EVP_CIPHER_CTX_get_key_length(context)!=32 || EVP_CipherUpdate(context,NULL,&n,aad,212)!=1 || EVP_CipherUpdate(context,NULL,&n,length,4)!=1 ||
       EVP_CipherUpdate(context,NULL,&n,wrapped,(int)wrapped_size)!=1 ||
       (!encrypt && EVP_CIPHER_CTX_ctrl(context,EVP_CTRL_AEAD_SET_TAG,16,tag)!=1) ||
       EVP_CipherUpdate(context,output,&n,input,32)!=1 || n!=32 ||
       EVP_CipherFinal_ex(context,output+n,&final)!=1 || final!=0 ||
       (encrypt && EVP_CIPHER_CTX_ctrl(context,EVP_CTRL_AEAD_GET_TAG,16,tag)!=1))goto done;
    result=0;
done:EVP_CIPHER_CTX_free(context);EVP_CIPHER_free(cipher);return result;
}
int imortal_ed25519_seal(const struct imortal_engine_operation *input,uint64_t revision,unsigned char sealed[IMORTAL_SEALED_MAX],size_t *length){
    if(sealed)memset(sealed,0,IMORTAL_SEALED_MAX);
    if(length)*length=0;
    if(!sealed || !length)return -1;
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    unsigned char header[212],hash[32];
    if(imortal_ed25519_seal_aad(input,revision,header)!=0 || digest(header,212,hash)!=0 || CRYPTO_memcmp(hash,input->message_digest,32)!=0)return -1;
    struct imortal_engine_operation op=*input;struct key_slot *key=seal_key(&op);
    busy=1;int result=-1;unsigned char *dek=NULL,*seed=NULL,*temporary=NULL,*original_dek=NULL;
    size_t wrapped_size=4096,seed_size=32;unsigned char provider_aad[212];
    if(current(IMORTAL_CHECK,op)!=0 || consume(op)!=0 || current(IMORTAL_CHECK,op)!=0)goto done;
    key->attempted_revision=revision; /* never refund uncertain seal revisions */
    dek=imortal_guarded_alloc(32);seed=imortal_guarded_alloc(32);original_dek=imortal_guarded_alloc(32);temporary=imortal_guarded_alloc(IMORTAL_SEALED_MAX);
    if(!dek || !seed || !original_dek || !temporary || RAND_bytes_ex(library,dek,32,256)!=1 || RAND_bytes_ex(library,temporary+212,12,128)!=1)goto done;
    memcpy(temporary,header,212);memcpy(provider_aad,header,212);memcpy(original_dek,dek,32);
    if(wrap_dek(dek,provider_aad,temporary+276,&wrapped_size,storage_context)!=1 || wrapped_size<48 || wrapped_size>4096 ||
       CRYPTO_memcmp(provider_aad,header,212) || CRYPTO_memcmp(dek,original_dek,32) || current(IMORTAL_CHECK,op)!=0)goto done;
    /* Catch an accidental plaintext-DEK wrapper; this is not HSM provenance. */
    for(size_t i=0;i+32<=wrapped_size;++i)if(CRYPTO_memcmp(temporary+276+i,dek,32)==0)goto done;
    seal_u32(temporary+224,(uint32_t)wrapped_size);
    if(EVP_PKEY_get_raw_private_key(key->key,seed,&seed_size)!=1 || seed_size!=32 ||
       seal_cipher(1,dek,temporary+212,temporary,temporary+224,temporary+276,wrapped_size,seed,temporary+228,temporary+260)!=0 ||
       current(IMORTAL_CHECK,op)!=0 || current(IMORTAL_FINISH,op)!=0 || current(IMORTAL_CHECK,op)!=0 ||
       digest(temporary,276+wrapped_size,key->sealed_digest)!=0)goto done;
    key->sealed_revision=revision;key->sealed_ready=1;memcpy(sealed,temporary,276+wrapped_size);*length=276+wrapped_size;result=0;
done:
    if(seed && imortal_guarded_free(seed,32)!=0)result=-1;
    if(dek && imortal_guarded_free(dek,32)!=0)result=-1;
    if(original_dek && imortal_guarded_free(original_dek,32)!=0)result=-1;
    if(temporary && imortal_guarded_free(temporary,IMORTAL_SEALED_MAX)!=0)result=-1;
    if(result){memset(sealed,0,IMORTAL_SEALED_MAX);*length=0;}
    ERR_clear_error();busy=0;return result;
}
int imortal_ed25519_forget(const struct imortal_engine_operation *input){
    if(state!=1 || busy || !valid(input,IMORTAL_FORGET) || imortal_runtime_guard_check()!=0)return -1;
    struct imortal_engine_operation op=*input;struct key_slot *key=seal_key(&op);
    if(!key || !key->key || !key->sealed_ready || key->attempted_revision!=key->sealed_revision || CRYPTO_memcmp(key->sealed_digest,op.message_digest,32) || !seal_public_matches(key,&op))return -1;
    busy=1;int result=-1;
    if(record_is_current(op,key->sealed_revision)!=0 || current(IMORTAL_CHECK,op)!=0 || consume(op)!=0 ||
       record_is_current(op,key->sealed_revision)!=0 || current(IMORTAL_CHECK,op)!=0)goto done;
    EVP_PKEY_free(key->key);key->key=NULL;
    if(current(IMORTAL_FINISH,op)==0 && current(IMORTAL_CHECK,op)==0)result=0;
done:ERR_clear_error();busy=0;return result;
}
int imortal_ed25519_restore(const struct imortal_engine_operation *input,const unsigned char *sealed,size_t length){
    if (imortal_treasury_jit_signing_admission() != 0) return -1;
    if(state!=1 || busy || !unwrap_dek || !wrap_dek || !valid(input,IMORTAL_RESTORE) || !sealed || length<324 || length>IMORTAL_SEALED_MAX || imortal_runtime_guard_check()!=0)return -1;
    struct imortal_engine_operation op=*input;busy=1;int result=-1,installed=0;EVP_PKEY *restored=NULL;
    unsigned char *snapshot=imortal_guarded_alloc(length),*dek=NULL,*seed=NULL;unsigned char hash[32],after[32],pub[32],provider_aad[212];size_t pub_size=32;
    struct key_slot *key=NULL;
    if(!snapshot)goto done;
    memcpy(snapshot,sealed,length);uint32_t wrapped_size=seal_read32(snapshot+224);uint64_t revision=seal_read64(snapshot+204);
    if(wrapped_size<48 || wrapped_size>4096 || length!=276+wrapped_size || !revision || revision==UINT64_MAX ||
       memcmp(snapshot,"IMSEAL01",8) || seal_read32(snapshot+8)!=op.purpose || CRYPTO_memcmp(snapshot+12,op.scope_digest,32) || CRYPTO_memcmp(snapshot+44,op.key_ref,32) ||
       CRYPTO_memcmp(snapshot+108,storage_policy.engine_binding,32) || CRYPTO_memcmp(snapshot+140,storage_policy.release_policy,32) || CRYPTO_memcmp(snapshot+172,storage_policy.wrapping_key_version,32) ||
       digest(snapshot+76,32,hash)!=0 || CRYPTO_memcmp(hash,op.public_key_digest,32) || digest(snapshot,length,hash)!=0 || CRYPTO_memcmp(hash,op.message_digest,32))goto done;
    for(size_t i=0;i<16;++i)if(keys[i].allocated && CRYPTO_memcmp(keys[i].reference,op.key_ref,32)==0){
        if(keys[i].purpose!=op.purpose || CRYPTO_memcmp(keys[i].scope,op.scope_digest,32) || CRYPTO_memcmp(keys[i].public_key,snapshot+76,32))goto done;
        key=&keys[i];break;
    }
    if(key && (key->key || revision<key->attempted_revision))goto done;
    if(!key){for(size_t i=0;i<16;++i)if(!keys[i].allocated){key=&keys[i];break;}}
    if(!key || record_is_current(op,revision)!=0 || current(IMORTAL_CHECK,op)!=0 || consume(op)!=0 ||
       record_is_current(op,revision)!=0 || current(IMORTAL_CHECK,op)!=0)goto done;
    key->allocated=1;key->purpose=op.purpose;memcpy(key->reference,op.key_ref,32);memcpy(key->scope,op.scope_digest,32);memcpy(key->public_key,snapshot+76,32);key->attempted_revision=revision;
    dek=imortal_guarded_alloc(32);seed=imortal_guarded_alloc(32);memcpy(provider_aad,snapshot,212);
    if(!dek || !seed || unwrap_dek(snapshot+276,wrapped_size,provider_aad,dek,storage_context)!=1 || CRYPTO_memcmp(provider_aad,snapshot,212) || digest(snapshot,length,after)!=0 || CRYPTO_memcmp(after,op.message_digest,32) || record_is_current(op,revision)!=0 || current(IMORTAL_CHECK,op)!=0 ||
       seal_cipher(0,dek,snapshot+212,snapshot,snapshot+224,snapshot+276,wrapped_size,snapshot+228,seed,snapshot+260)!=0)goto done;
    restored=EVP_PKEY_new_raw_private_key_ex(library,"ED25519","provider=default",seed,32);
    if(!restored || EVP_PKEY_get_raw_public_key(restored,pub,&pub_size)!=1 || pub_size!=32 || CRYPTO_memcmp(pub,snapshot+76,32) ||
       current(IMORTAL_CHECK,op)!=0 || current(IMORTAL_FINISH,op)!=0 || record_is_current(op,revision)!=0 || current(IMORTAL_CHECK,op)!=0)goto done;
    key->key=restored;restored=NULL;installed=1;key->sealed_revision=revision;key->sealed_ready=1;memcpy(key->sealed_digest,hash,32);result=0;
done:
    EVP_PKEY_free(restored);
    if(seed && imortal_guarded_free(seed,32)!=0)result=-1;
    if(dek && imortal_guarded_free(dek,32)!=0)result=-1;
    if(snapshot && imortal_guarded_free(snapshot,length)!=0)result=-1;
    if(result && installed && key && key->key){EVP_PKEY_free(key->key);key->key=NULL;}
    ERR_clear_error();busy=0;return result;
}
