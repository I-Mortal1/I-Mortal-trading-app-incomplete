/* I_Mortal fixed native diagnostic entry. Not a production custody launcher.
 * The filter constructor is compiled into this executable, not preloaded.
 * No model-controlled arguments, plugins, environment or executable paths.
 */
#include "analysis_syscalls.c"
#include <dlfcn.h>
#include "entry_input_policy.h"
#include "sealed_node_library.h"
#include "node_symbol_owner.h"

/* The executable must have arrived as a non-writable, sealed anonymous file.
 * These local kernel properties are not independent image approval. */
static int sealed_executable(void) {
    int fd=open("/proc/self/exe",O_RDONLY|O_CLOEXEC);
    if(fd<0)return 0;
    struct stat metadata;
    const int required=F_SEAL_SEAL|F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK;
    int seals=fcntl(fd,F_GET_SEALS);
    int valid=seals>=0 && (seals&required)==required
        && fstat(fd,&metadata)==0 && S_ISREG(metadata.st_mode)
        && metadata.st_nlink==0 && metadata.st_uid==geteuid()
        && (metadata.st_mode&0777)==0500 && metadata.st_size>0 && metadata.st_size<=1024*1024;
    if(close(fd)!=0)valid=0;
    return valid;
}

int main(int argc,char **argv) {
    if(!exact_environment() || !exact_arguments(argc,argv))return 125;
    if(!exact_descriptors())return 123;
    if(!sealed_executable())return 122;
    if(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1 || prctl(PR_GET_SECCOMP,0,0,0,0)!=2)return 126;
    /* This exact Node 22 library and exported ABI are private diagnostic image
     * inputs. Library provenance and admission still need independent approval.
     * Loading fails closed; there is no fallback executable or shell. */
    int library_fd=sealed_node_library();if(library_fd<0)return 127;
    char library_path[64];int count=snprintf(library_path,sizeof(library_path),"/proc/self/fd/%d",library_fd);
    if(count<1 || (size_t)count>=sizeof(library_path)){close(library_fd);return 127;}
    void *library=dlopen(library_path,RTLD_NOW|RTLD_GLOBAL);
    if(!library){close(library_fd);return 127;}
    void *symbol=dlsym(library,"_ZN4node5StartEiPPc");
    if(!node_symbol_owned(library,symbol,library_fd,library_path)){close(library_fd);return 127;}
    if(close(library_fd)!=0)return 127;
    int(*start)(int,char **)=NULL;
    _Static_assert(sizeof(start)==sizeof(symbol),"I_Mortal POSIX function pointer ABI required");
    memcpy(&start,&symbol,sizeof(start));
    if(!start)return 127;
    return start(argc,argv);
}
