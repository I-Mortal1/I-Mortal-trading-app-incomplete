/* Private predicate fixture; no real device and no production entry point. */
#include "../execution_registry_exec.c"
#include <assert.h>
#include <sys/mman.h>
static void capsule_write_u64(unsigned char *out,uint64_t value){for(int i=7;i>=0;i--){out[i]=(unsigned char)value;value>>=8;}}
static void test_capsules(void){
 assert(!device_capsule_matches(-1,NULL));
 const struct imortal_registry_tpm_identity expected={0x0102030405060708ULL,0x1122334455667788ULL,0x2132435465768798ULL};
 for(int mode=0;mode<11;mode++){
  unsigned char raw[34]={0};memcpy(raw,"IMRTDEV1",8);capsule_write_u64(raw+8,expected.object_device);capsule_write_u64(raw+16,expected.inode);capsule_write_u64(raw+24,expected.device_number);raw[32]='{';raw[33]='}';size_t length=34;
  const struct imortal_registry_tpm_identity *pins=&expected;
  if(mode==1)pins=NULL;
  if(mode==2)raw[7]='2';
  if(mode==3)length=31;
  if(mode==4)length=32;
  if(mode>=5&&mode<=7)memset(raw+8+(mode-5)*8,0,8);
  if(mode==8)raw[15]^=1;
  if(mode>=9){raw[0]='{';raw[1]='}';length=2;if(mode==9)pins=NULL;}
  int fd=memfd_create("public-device-capsule-test",MFD_ALLOW_SEALING|MFD_CLOEXEC);assert(fd>=0);assert(write(fd,raw,length)==(ssize_t)length);assert(!fcntl(fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK));assert(lseek(fd,1,SEEK_SET)==1);
  assert(device_capsule_matches(fd,pins)==(mode==0||mode==9));assert(!close(fd));
 }
}
int main(void){test_capsules();
 struct stat actual={0};actual.st_dev=11;actual.st_ino=22;actual.st_rdev=33;
 const struct imortal_registry_tpm_identity valid={11,22,33};
 assert(device_identity_matches(&actual,&valid));
 assert(!device_identity_matches(&actual,NULL));
 for(int i=0;i<3;i++){
  struct imortal_registry_tpm_identity pins=valid;
  if(i==0)pins.object_device=0;
  if(i==1)pins.inode=0;
  if(i==2)pins.device_number=0;
  assert(!device_identity_matches(&actual,&pins));
  pins=valid;
  if(i==0)pins.object_device++;
  if(i==1)pins.inode++;
  if(i==2)pins.device_number++;
  assert(!device_identity_matches(&actual,&pins));
 }
 return 0;
}
