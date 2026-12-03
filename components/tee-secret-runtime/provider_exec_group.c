#include "provider_exec_group.h"
#include "provider_exec.h"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
struct launch {
    struct imortal_provider_executable roles[3];
    int handles[15];unsigned handles_count;
    int (*prepare)(unsigned,const struct imortal_provider_child [3],void *);
    void *context;
};
static int keep(const struct imortal_provider_executable *role,int fd){
    if(role->executable==fd)return 1;
    for(unsigned i=0;i<role->application_count;i++)if(role->application_fds[i]==fd)return 1;
    return 0;
}
static int enter(struct launch *launch,unsigned index){
    const struct imortal_provider_executable *role=&launch->roles[index];
    for(unsigned i=0;i<launch->handles_count;i++)if(!keep(role,launch->handles[i])&&close(launch->handles[i]))return 0;
    return imortal_provider_exec(role->executable,role->approved_sha256,index+1,role->application_fds,role->application_count);
}
static int registry(void *p){return enter(p,0);}
static int release(void *p){return enter(p,1);}
static int admission(void *p){return enter(p,2);}
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *p){
    struct launch *launch=p;return launch->prepare(phase,children,launch->context);
}
static int add(struct launch *launch,int fd){
    if(fd<3||fcntl(fd,F_GETFD)<0)return 0;
    for(unsigned i=0;i<launch->handles_count;i++)if(launch->handles[i]==fd)return 1;
    if(launch->handles_count>=15)return 0;
    launch->handles[launch->handles_count++]=fd;return 1;
}
int imortal_provider_exec_group(struct imortal_provider_group *state,unsigned timeout,
    const struct imortal_provider_executable roles[3],
    int (*callback)(unsigned,const struct imortal_provider_child [3],void *),void *context){
    if(!state||state->used)return 0;
    struct launch launch={.prepare=callback,.context=context};
    if(!roles||!callback)goto invalid;
    memcpy(launch.roles,roles,sizeof(launch.roles));
    for(unsigned i=0;i<3;i++){
        const struct imortal_provider_executable *role=&launch.roles[i];
        if(role->application_count>4||!add(&launch,role->executable))goto invalid;
        for(unsigned j=0;j<role->application_count;j++){
            int fd=role->application_fds[j];
            for(unsigned k=0;k<3;k++)if(fd==launch.roles[k].executable)goto invalid;
            for(unsigned k=0;k<j;k++)if(fd==role->application_fds[k])goto invalid;
            if(!add(&launch,fd))goto invalid;
        }
    }
    int (*const entries[3])(void *)={registry,release,admission};
    return imortal_provider_group_supervise(state,timeout,entries,prepare,&launch);
invalid:
    /* Invalid input consumes the same one-attempt state without launching. */
    return imortal_provider_group_supervise(state,timeout,NULL,NULL,NULL);
}
