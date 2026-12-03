#define _GNU_SOURCE
#include "../sealed_store.h"
#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
/* Process-exit cut points only; not a hardware power-loss simulation. No key
 * material, native key authority or real wallet is used by this test. */
static int cut, syncs;
int __real_fsync(int);
int __real_linkat(int,const char *,int,const char *,int);
int __real_unlinkat(int,const char *,int);
int __wrap_fsync(int fd) {
    int result=__real_fsync(fd);syncs++;
    if(!result&&((cut==1&&syncs==1)||(cut==4&&syncs==2)))_exit(80+cut);
    return result;
}
int __wrap_linkat(int a,const char *b,int c,const char *d,int e) {
    int result=__real_linkat(a,b,c,d,e);
    if(!result&&cut==2)_exit(82);
    return result;
}
int __wrap_unlinkat(int a,const char *b,int c) {
    int result=__real_unlinkat(a,b,c);
    if(!result&&cut==3)_exit(83);
    return result;
}
int main(void) {
    unsigned char blob[324]={0},digest[32],out[IMORTAL_SEALED_MAX];size_t length;
    memcpy(blob,"IMSEAL01",8);SHA256(blob,sizeof(blob),digest);
    for(int point=1;point<=4;point++){
        char path[]="/var/tmp/imortal-store-crash-XXXXXX";
        assert(mkdtemp(path));int dir=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(dir>=0);
        pid_t child=fork();assert(child>=0);
        if(!child){cut=point;syncs=0;imortal_sealed_publish(dir,digest,blob,sizeof(blob));_exit(1);}
        int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==80+point);
        close(dir);dir=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(dir>=0);
        int result=imortal_sealed_confirm(dir,digest,out,&length);
        if(point<=2){assert(result==IMORTAL_STORE_DENIED&&length==0);}
        else {assert(result==IMORTAL_STORE_DURABLE&&length==sizeof(blob)&&!memcmp(blob,out,length));}
        /* Test cleanup only. Production supplies no orphan scanner/remover. */
        DIR *entries=fdopendir(dup(dir));assert(entries);struct dirent *entry;
        unsigned removed=0;
        while((entry=readdir(entries))){
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            assert(strlen(entry->d_name)==64||(!strncmp(entry->d_name,".tmp-",5)&&strlen(entry->d_name)==37));
            assert(!unlinkat(dir,entry->d_name,0));removed++;
        }
        assert(removed==(point==2?2u:1u));closedir(entries);close(dir);assert(!rmdir(path));
    }
    puts("four publication process-exit cuts passed; no current-record or key-release authority inferred");
    return 0;
}
