#define _GNU_SOURCE
#include "sealed_store.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <errno.h>
#include <string.h>

static int directory_ok(int fd) {
    struct stat st;
    return fstat(fd,&st)==0 && S_ISDIR(st.st_mode) &&
        st.st_uid==geteuid() && (st.st_mode&07777)==0700;
}
static void hex(const unsigned char *bytes,size_t n,char *out) {
    static const char digits[]="0123456789abcdef";
    for(size_t i=0;i<n;i++){out[2*i]=digits[bytes[i]>>4];out[2*i+1]=digits[bytes[i]&15];}
    out[2*n]=0;
}
static int valid(const unsigned char *bytes,size_t n,const unsigned char digest[32]) {
    unsigned char actual[32];
    return bytes && digest && n>=324 && n<=IMORTAL_SEALED_MAX &&
        memcmp(bytes,"IMSEAL01",8)==0 && SHA256(bytes,n,actual)!=NULL &&
        CRYPTO_memcmp(actual,digest,32)==0;
}
static int read_record(int dir,const unsigned char digest[32],
    unsigned char out[IMORTAL_SEALED_MAX],size_t *length,int synchronize) {
    char name[65];struct stat before,after;int fd=-1,ok=0;
    unsigned char snapshot[IMORTAL_SEALED_MAX];size_t offset=0;
    if(length)*length=0;
    if(out)memset(out,0,IMORTAL_SEALED_MAX);
    if(!out||!length||!digest||!directory_ok(dir))return 0;
    hex(digest,32,name);
    fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0)goto done;
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=geteuid()||
       (before.st_mode&07777)!=0600||before.st_nlink!=1||before.st_size<324||
       before.st_size>IMORTAL_SEALED_MAX)goto done;
    while(offset<(size_t)before.st_size){
        ssize_t n=read(fd,snapshot+offset,(size_t)before.st_size-offset);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto done;
        offset+=(size_t)n;
    }
    unsigned char extra;
    if(read(fd,&extra,1)!=0||fstat(fd,&after)||after.st_size!=before.st_size||
       after.st_nlink!=1||after.st_uid!=geteuid()||(after.st_mode&07777)!=0600||
       !directory_ok(dir)||!valid(snapshot,offset,digest))goto done;
    if(synchronize && (fsync(fd)||fsync(dir)||!directory_ok(dir))){
        ok=IMORTAL_STORE_UNCERTAIN;goto done;
    }
    memcpy(out,snapshot,offset);*length=offset;ok=IMORTAL_STORE_DURABLE;
done:
    if(fd>=0)close(fd);
    return ok;
}
int imortal_sealed_read(int dir,const unsigned char digest[32],
    unsigned char out[IMORTAL_SEALED_MAX],size_t *length) {
    return read_record(dir,digest,out,length,0);
}
int imortal_sealed_confirm(int dir,const unsigned char digest[32],
    unsigned char out[IMORTAL_SEALED_MAX],size_t *length) {
    return read_record(dir,digest,out,length,1);
}
int imortal_sealed_publish(int dir,const unsigned char digest[32],
    const unsigned char *ciphertext,size_t length) {
    unsigned char snapshot[IMORTAL_SEALED_MAX],random[16],check[IMORTAL_SEALED_MAX];
    char target[65],temporary[38]=".tmp-";int fd=-1,published=0,result=0;
    size_t offset=0,checked=0;
    if(!digest||!ciphertext||length<324||length>IMORTAL_SEALED_MAX||!directory_ok(dir))return 0;
    memcpy(snapshot,ciphertext,length);
    if(!valid(snapshot,length,digest)||getrandom(random,sizeof(random),0)!=(ssize_t)sizeof(random))return 0;
    hex(digest,32,target);hex(random,sizeof(random),temporary+5);
    fd=openat(dir,temporary,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return 0;
    if(fchmod(fd,0600))goto done;
    while(offset<length){
        ssize_t n=write(fd,snapshot+offset,length-offset);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto done;
        offset+=(size_t)n;
    }
    if(fsync(fd)||!directory_ok(dir))goto done;
    int closed=close(fd);fd=-1;
    if(closed)goto done;
    /* linkat has no replacement semantics. Existing records, symlinks and
     * directories cause denial. No caller-controlled pathname is accepted. */
    if(linkat(dir,temporary,dir,target,0))goto done;
    published=1;
    if(unlinkat(dir,temporary,0))goto done;
    temporary[0]=0;
    if(fsync(dir)||!imortal_sealed_read(dir,digest,check,&checked)||checked!=length||
       CRYPTO_memcmp(snapshot,check,length)!=0)goto done;
    result=IMORTAL_STORE_DURABLE;
done:
    if(fd>=0)close(fd);
    if(temporary[0])unlinkat(dir,temporary,0);
    if(published&&!result)result=IMORTAL_STORE_UNCERTAIN;
    return result;
}
