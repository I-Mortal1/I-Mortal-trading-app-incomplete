#define _GNU_SOURCE
/* I_Mortal operator stress fixture ONLY. Never package as a model tool. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char group[256],base[512];
static void fail(void){_exit(81);}
static void file(char *out,size_t size,const char *name){
 char path[600];if(snprintf(path,sizeof path,"%s/%s",base,name)<0)fail();
 int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)fail();
 ssize_t n=read(fd,out,size-1);if(n<1||(size_t)n==size-1)fail();out[n]=0;if(close(fd))fail();
}
static unsigned long long number(const char *name){char text[64],extra;unsigned long long n;file(text,sizeof text,name);if(sscanf(text,"%llu %c",&n,&extra)!=1)fail();return n;}
static unsigned long long counter(const char *name,const char *key){
 char text[2048],*save=NULL;file(text,sizeof text,name);
 for(char *line=strtok_r(text,"\n",&save);line;line=strtok_r(NULL,"\n",&save)){char k[64],extra;unsigned long long n;if(sscanf(line,"%63s %llu %c",k,&n,&extra)==2&&!strcmp(k,key))return n;}fail();return 0;
}
static void setup(void){
 if(getuid()==0||geteuid()==0)fail();
 FILE *in=fopen("/proc/self/cgroup","r");if(!in)fail();char text[300];if(!fgets(text,sizeof text,in)||fclose(in)||strncmp(text,"0::",3))fail();
 size_t n=strcspn(text+3,"\n");if(n>=sizeof group)fail();memcpy(group,text+3,n);group[n]=0;
 if(!strstr(group,"/I_Mortal-analysis-fixture-")||strstr(group,".."))fail();
 for(size_t i=0;i<n;i++)if(!strchr("/._-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",group[i]))fail();
 if(snprintf(base,sizeof base,"/sys/fs/cgroup%s",group)<0)fail();
 char cpu[80],extra;unsigned long long quota,period;file(cpu,sizeof cpu,"cpu.max");
 if(sscanf(cpu,"%llu %llu %c",&quota,&period,&extra)!=2||!period||quota*2!=period)fail();
 if(number("memory.max")!=268435456||number("memory.swap.max")!=0||number("pids.max")!=128||number("memory.oom.group")!=1)fail();
 struct rlimit fd,core;if(getrlimit(RLIMIT_NOFILE,&fd)||fd.rlim_cur!=256||fd.rlim_max!=256||getrlimit(RLIMIT_CORE,&core)||core.rlim_cur!=0)fail();
}
static double seconds(void){struct timespec ts;if(clock_gettime(CLOCK_MONOTONIC,&ts))fail();return ts.tv_sec+ts.tv_nsec/1e9;}
int main(int argc,char **argv){
 setvbuf(stdout,NULL,_IONBF,0);if(argc!=2)fail();setup();
 if(!strcmp(argv[1],"bounds")){
  int fds[256],count=0;for(;count<256;count++){fds[count]=open("/dev/null",O_RDONLY|O_CLOEXEC);if(fds[count]<0)break;}if(errno!=EMFILE||count<200||count>=256)fail();for(int i=0;i<count;i++)if(close(fds[i]))fail();
  unsigned long long before=counter("pids.events","max");pid_t children[128];int made=0;
  for(;made<128;made++){pid_t pid=fork();if(pid<0)break;if(!pid){for(;;)pause();}children[made]=pid;}
  int pids_denied=errno==EAGAIN&&made>0&&made<128&&counter("pids.events","max")>before;
  for(int i=0;i<made;i++){if(kill(children[i],SIGKILL))fail();}
  for(int i=0;i<made;i++){if(waitpid(children[i],NULL,0)!=children[i])fail();}
  if(!pids_denied)fail();
  unsigned long long throttled=counter("cpu.stat","nr_throttled");double until=seconds()+2;volatile unsigned long value=1;while(seconds()<until)value=value*1664525UL+1013904223UL;
  if(counter("cpu.stat","nr_throttled")<=throttled)fail();
  printf("{\"mode\":\"bounds\",\"uid\":%u,\"group\":\"%s\",\"fd_denied\":true,\"pids_denied\":true,\"cpu_throttled\":true,\"children\":%d}\n",(unsigned)getuid(),group,made);return 0;
 }
 if(!strcmp(argv[1],"retire")){
  int pipefd[2];if(pipe2(pipefd,O_CLOEXEC))fail();signal(SIGTERM,SIG_IGN);
  pid_t child=fork();if(child<0)fail();
  if(!child){close(pipefd[0]);pid_t grand=fork();if(grand<0)fail();if(!grand){if(setsid()<0)fail();pid_t pid=getpid();if(write(pipefd[1],&pid,sizeof pid)!=sizeof pid)fail();close(pipefd[1]);for(;;)pause();}close(pipefd[1]);for(;;)pause();}
  close(pipefd[1]);pid_t grand;if(read(pipefd[0],&grand,sizeof grand)!=sizeof grand)fail();close(pipefd[0]);
  printf("{\"mode\":\"retire\",\"uid\":%u,\"group\":\"%s\",\"pids\":[%d,%d,%d],\"grandchild_setsid\":true}\n",(unsigned)getuid(),group,getpid(),child,grand);for(;;)pause();
 }
 if(!strcmp(argv[1],"oom")){
  int pipefd[2];if(pipe2(pipefd,O_CLOEXEC))fail();pid_t child=fork();if(child<0)fail();
  if(!child){close(pipefd[1]);char go;if(read(pipefd[0],&go,1)!=1||go!='G')fail();close(pipefd[0]);size_t length=384UL*1024*1024;volatile unsigned char *memory=malloc(length);if(!memory)fail();for(size_t i=0;i<length;i+=4096)memory[i]=1;fail();}
  close(pipefd[0]);printf("{\"mode\":\"oom\",\"uid\":%u,\"group\":\"%s\",\"pids\":[%d,%d]}\n",(unsigned)getuid(),group,getpid(),child);
  char go;if(read(STDIN_FILENO,&go,1)!=1||go!='G')fail();if(write(pipefd[1],&go,1)!=1)fail();close(pipefd[1]);for(;;)pause();
 }
 fail();return 81;
}
