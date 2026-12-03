#define _GNU_SOURCE
#include "../sealed_store.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
static int fail_sync, sync_calls;
int __real_fsync(int);
int __wrap_fsync(int fd) {
    if(++sync_calls==fail_sync){errno=EIO;return -1;}
    return __real_fsync(fd);
}
static void name_of(const unsigned char d[32],char name[65]) {
    for(unsigned i=0;i<32;i++)snprintf(name+2*i,3,"%02x",d[i]);
}
int main(void) {
    char directory[]="/var/tmp/imortal-store-test-XXXXXX",name[65];
    unsigned char blob[324]={0},digest[32],out[IMORTAL_SEALED_MAX];size_t n=99;
    assert(mkdtemp(directory));int dir=open(directory,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(dir>=0);memcpy(blob,"IMSEAL01",8);SHA256(blob,sizeof(blob),digest);name_of(digest,name);
    assert(imortal_sealed_publish(dir,digest,blob,sizeof(blob))==IMORTAL_STORE_DURABLE);
    assert(imortal_sealed_read(dir,digest,out,&n)&&n==sizeof(blob)&&!memcmp(blob,out,n));
    assert(!imortal_sealed_publish(dir,digest,blob,sizeof(blob))); /* no overwrite */
    assert(!fchmodat(dir,name,0644,0));assert(!imortal_sealed_read(dir,digest,out,&n)&&n==0);
    for(size_t i=0;i<sizeof(out);i++)assert(!out[i]);
    assert(!fchmodat(dir,name,0600,0));
    assert(!linkat(dir,name,dir,"extra",0));assert(!imortal_sealed_read(dir,digest,out,&n));
    assert(!unlinkat(dir,"extra",0));assert(!unlinkat(dir,name,0));
    assert(!symlinkat("/dev/null",dir,name));
    assert(!imortal_sealed_publish(dir,digest,blob,sizeof(blob)));
    assert(!imortal_sealed_read(dir,digest,out,&n));assert(!unlinkat(dir,name,0));
    assert(!mkdirat(dir,name,0700));assert(!imortal_sealed_read(dir,digest,out,&n));
    assert(!unlinkat(dir,name,AT_REMOVEDIR));
    assert(!fchmod(dir,0755));assert(!imortal_sealed_publish(dir,digest,blob,sizeof(blob)));
    assert(!fchmod(dir,0700));
    sync_calls=0;fail_sync=1; /* file sync fails before publication */
    assert(!imortal_sealed_publish(dir,digest,blob,sizeof(blob)));
    assert(faccessat(dir,name,F_OK,AT_SYMLINK_NOFOLLOW)<0);
    sync_calls=0;fail_sync=2; /* directory sync fails after publication */
    assert(imortal_sealed_publish(dir,digest,blob,sizeof(blob))==IMORTAL_STORE_UNCERTAIN);
    fail_sync=0;assert(imortal_sealed_read(dir,digest,out,&n)); /* presence is not commit */
    sync_calls=0;fail_sync=1;
    assert(imortal_sealed_confirm(dir,digest,out,&n)==IMORTAL_STORE_UNCERTAIN&&n==0);
    for(size_t i=0;i<sizeof(out);i++)assert(!out[i]);
    sync_calls=0;fail_sync=2;
    assert(imortal_sealed_confirm(dir,digest,out,&n)==IMORTAL_STORE_UNCERTAIN&&n==0);
    fail_sync=0;
    assert(imortal_sealed_confirm(dir,digest,out,&n)==IMORTAL_STORE_DURABLE&&n==sizeof(blob));
    int fd=openat(dir,name,O_WRONLY|O_NOFOLLOW);assert(fd>=0);
    assert(pwrite(fd,"x",1,300)==1);close(fd);
    assert(!imortal_sealed_read(dir,digest,out,&n));assert(!unlinkat(dir,name,0));
    assert(imortal_sealed_confirm(dir,digest,out,&n)==IMORTAL_STORE_DENIED&&n==0);
    digest[0]^=1;assert(!imortal_sealed_publish(dir,digest,blob,sizeof(blob)));
    close(dir);assert(!rmdir(directory));
    puts("ciphertext store publication, tamper and uncertain-sync cases passed; no authority accepted");
    return 0;
}
