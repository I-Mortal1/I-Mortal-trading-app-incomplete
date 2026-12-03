#include "../registry_receipt.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "vectors.h"
struct fixture {uint64_t now;unsigned calls;int revoke,advance,fail_clock,mutate;struct imortal_registry_profile *profile;struct imortal_registry_receipt *receipt;};
static int clock_fixture(uint64_t *now,void *context){struct fixture *f=context;*now=f->now;return f->fail_clock?0:1;}
static int admitted(struct imortal_registry_profile profile,void *context){
    struct fixture *f=context;(void)profile;f->calls++;
    if(f->mutate&&f->calls==1){f->profile->key_version[0]='x';f->receipt->signature[0]^=1;}
    if(f->advance&&f->calls==2)f->now=1015;
    return f->revoke&&f->calls==2?0:1;
}
static int verify(struct imortal_registry_profile *p,struct imortal_registry_challenge *q,
    struct imortal_registry_receipt *r,struct fixture *f){f->calls=0;return imortal_registry_verify(p,q,r,clock_fixture,admitted,f);}
int main(void){
    struct imortal_registry_profile profile={0};memcpy(profile.public_key_der,public_key,sizeof(public_key));
    profile.public_key_length=sizeof(public_key);memcpy(profile.key_version,TEST_VERSION,sizeof(TEST_VERSION));
    struct imortal_registry_challenge q={.action=1,.started_at=1000};
    memset(q.engine_binding,0x11,32);memset(q.nonce,0x22,32);memset(q.request_digest,0x33,32);
    struct imortal_registry_receipt r={.action=1,.result=1,.issued_at=1000,.expires_at=1015};
    memcpy(r.engine_binding,q.engine_binding,32);memcpy(r.nonce,q.nonce,32);memcpy(r.request_digest,q.request_digest,32);
    memcpy(r.signature,signatures[0],64);struct fixture f={.now=1000,.profile=&profile,.receipt=&r};
    assert(!verify(&profile,&q,&r,&f));assert(!imortal_runtime_guard_init());
    assert(!imortal_registry_verify(&profile,&q,&r,NULL,admitted,&f));
    assert(!imortal_registry_verify(&profile,&q,&r,clock_fixture,NULL,&f));
    for(unsigned action=1;action<=3;action++){
        q.action=r.action=action;memcpy(r.signature,signatures[action-1],64);assert(verify(&profile,&q,&r,&f));
    }
    q.action=r.action=1;memcpy(r.signature,signatures[0],64);
    const struct imortal_registry_profile original_profile=profile;
    const struct imortal_registry_receipt original=r;
    for(unsigned i=0;i<64;i++){r=original;r.signature[i]^=1;assert(!verify(&profile,&q,&r,&f));}
    r=original;memcpy(r.signature,high_s,64);assert(!verify(&profile,&q,&r,&f));
    r=original;memcpy(r.signature,wrong_role,64);assert(!verify(&profile,&q,&r,&f));
    r=original;memset(r.signature,0,64);assert(!verify(&profile,&q,&r,&f));
    r=original;r.nonce[0]^=1;assert(!verify(&profile,&q,&r,&f));
    r=original;r.engine_binding[0]^=1;assert(!verify(&profile,&q,&r,&f));
    r=original;r.request_digest[0]^=1;assert(!verify(&profile,&q,&r,&f));
    r=original;r.result=2;assert(!verify(&profile,&q,&r,&f));
    r=original;r.action=4;assert(!verify(&profile,&q,&r,&f));
    r=original;q.action=4;assert(!verify(&profile,&q,&r,&f));q.action=1;
    r.issued_at=UINT64_MAX;assert(!verify(&profile,&q,&r,&f));r=original;
    r.expires_at=1016;assert(!verify(&profile,&q,&r,&f));r=original;
    f.now=1015;assert(!verify(&profile,&q,&r,&f));f.now=999;assert(!verify(&profile,&q,&r,&f));f.now=1000;
    f.revoke=1;assert(!verify(&profile,&q,&r,&f));f.revoke=0;
    f.advance=1;assert(!verify(&profile,&q,&r,&f));f.advance=0;f.now=1000;
    f.fail_clock=1;assert(!verify(&profile,&q,&r,&f));f.fail_clock=0;
    profile.key_version[10]='"';assert(!verify(&profile,&q,&r,&f));profile=original_profile;
    memset(profile.key_version,'a',sizeof(profile.key_version));assert(!verify(&profile,&q,&r,&f));profile=original_profile;
    profile.public_key_length=129;assert(!verify(&profile,&q,&r,&f));profile=original_profile;
    profile.key_version[strlen(TEST_VERSION)-1]='2';assert(!verify(&profile,&q,&r,&f));profile=original_profile;
    profile.public_key_der[profile.public_key_length++]=0;assert(!verify(&profile,&q,&r,&f));profile=original_profile;
    memcpy(profile.public_key_der,wrong_curve,sizeof(wrong_curve));profile.public_key_length=sizeof(wrong_curve);
    assert(!verify(&profile,&q,&r,&f));profile=original_profile;
    f.mutate=1;assert(verify(&profile,&q,&r,&f));profile=original_profile;r=original;f.mutate=0;
    assert(verify(&profile,&q,&r,&f));
    puts("native public receipt interoperability, binding, low-S, freshness and immutable-copy cases passed");return 0;
}
