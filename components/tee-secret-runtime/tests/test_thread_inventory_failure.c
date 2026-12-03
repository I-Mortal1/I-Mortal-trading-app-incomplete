#define _GNU_SOURCE
#include "runtime_guard.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <sys/resource.h>

struct dirent *__real_readdir(DIR *directory);
struct dirent *__wrap_readdir(DIR *directory);
static int inject, observed_thread;
struct dirent *__wrap_readdir(DIR *directory){
    if(inject && observed_thread){inject=0;errno=EIO;return NULL;}
    struct dirent *entry=__real_readdir(directory);
    if(inject && entry && entry->d_name[0]>='0' && entry->d_name[0]<='9')observed_thread=1;
    return entry;
}
int main(void){
    struct rlimit core={0,0};assert(setrlimit(RLIMIT_CORE,&core)==0);
    assert(imortal_runtime_guard_inherited_descriptors(NULL,0)==0);
    inject=1;observed_thread=0;
    assert(imortal_runtime_guard_inherited_descriptors(NULL,0)==-1);
    assert(observed_thread && !inject);
    assert(imortal_runtime_guard_inherited_descriptors(NULL,0)==0);
    puts("partial-thread-inventory-io-error-denied-no-fallback");
    return 0;
}
