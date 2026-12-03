#define _GNU_SOURCE
#include "control_config_measurement.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int argc,char **argv){
 assert(argc==2);int c=argv[1][0]-'0';unsigned char bytes[2417]={0},out[32],expected[32],zero[32]={0};
 memcpy(bytes,"IMCF0001",8);bytes[2400]=42;
 int fd=memfd_create("public-config-fixture",MFD_ALLOW_SEALING);assert(fd>=0);
 size_t size=c==1?2415:c==2?2417:2416;
 if(c==3)bytes[0]='X';
 assert(write(fd,bytes,size)==(ssize_t)size);
 if(c!=4)assert(!fcntl(fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE));
 assert(dup2(fd,9)==9);if(fd!=9)close(fd);
 if(c==5)assert(!fcntl(9,F_SETFD,FD_CLOEXEC));
 if(c==6)close(9);
 if(c!=6)assert(lseek(9,17,SEEK_SET)==17);
 memset(out,0x55,32);int ok=imortal_control_config_measure(out);
 assert(ok==(c==0));
 if(ok){assert(SHA256(bytes,2416,expected));assert(!memcmp(out,expected,32));}
 else assert(!memcmp(out,zero,32));
 if(c!=6){assert(lseek(9,0,SEEK_CUR)==17);assert(fcntl(9,F_GETFD)==(c==5?FD_CLOEXEC:0));}
 assert(!imortal_control_config_measure(NULL));puts("PASS");return 0;
}
