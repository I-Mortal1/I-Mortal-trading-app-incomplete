/* I_Mortal post-load dispatch binding, not pre-load image admission.
 * Reads own public mapping metadata internally; never exports addresses.
 */
#ifndef I_MORTAL_NODE_SYMBOL_OWNER_H
#define I_MORTAL_NODE_SYMBOL_OWNER_H
#include <link.h>
#include <stdint.h>

/* Bounded readback of this one fixed public function, after readable RX mapping
 * validation. A snapshot is not race-free loading or ongoing code protection. */
static int node_symbol_bytes_match(int fd,const void *symbol,uint64_t offset,uint64_t size) {
    if(!size || size>65536)return 0;
    unsigned char expected[4096];
    const unsigned char *actual=symbol;
    for(uint64_t read=0;read<size;) {
        size_t count=size-read>sizeof(expected)?sizeof(expected):(size_t)(size-read);
        if(pread(fd,expected,count,(off_t)(offset+read))!=(ssize_t)count
            || memcmp(actual+read,expected,count)!=0)return 0;
        read+=count;
    }
    return 1;
}

static int node_symbol_file_offset(int fd,const struct stat *backing,uintptr_t relative,
                                   uint64_t size,uint64_t *expected) {
    Elf64_Ehdr header;
    if(pread(fd,&header,sizeof(header),0)!=(ssize_t)sizeof(header)
        || memcmp(header.e_ident,ELFMAG,SELFMAG)!=0 || header.e_ident[EI_CLASS]!=ELFCLASS64
        || header.e_ident[EI_DATA]!=ELFDATA2LSB || header.e_ident[EI_VERSION]!=EV_CURRENT
        || header.e_type!=ET_DYN || header.e_machine!=EM_X86_64 || header.e_version!=EV_CURRENT
        || header.e_ehsize!=sizeof(header) || header.e_phentsize!=sizeof(Elf64_Phdr)
        || !header.e_phnum || header.e_phnum>128 || header.e_phoff>(uint64_t)backing->st_size
        || (uint64_t)header.e_phnum*sizeof(Elf64_Phdr)>(uint64_t)backing->st_size-header.e_phoff)return 0;
    int found=0;
    for(unsigned i=0;i<header.e_phnum;i++) {
        Elf64_Phdr segment;
        if(pread(fd,&segment,sizeof(segment),(off_t)(header.e_phoff+i*sizeof(segment)))!=(ssize_t)sizeof(segment))return 0;
        if(segment.p_type!=PT_LOAD)continue;
        if(segment.p_filesz>segment.p_memsz || segment.p_offset>(uint64_t)backing->st_size
            || segment.p_filesz>(uint64_t)backing->st_size-segment.p_offset)return 0;
        if(!(segment.p_flags&PF_X) || (segment.p_flags&PF_W) || relative<segment.p_vaddr)continue;
        uint64_t delta=relative-segment.p_vaddr;
        if(delta>=segment.p_filesz || size>segment.p_filesz-delta)continue;
        if(found)return 0;
        *expected=segment.p_offset+delta;found=1;
    }
    return found;
}

static int node_symbol_owned(void *library,void *symbol,int fd,const char *path) {
    struct link_map *map=NULL;Dl_info info;struct stat backing;ElfW(Sym) *definition=NULL;
    const int required=F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
    int seals=fcntl(fd,F_GET_SEALS);
    if(!library || !symbol || seals<0 || (seals&required)!=required
        || fstat(fd,&backing)!=0 || !S_ISREG(backing.st_mode) || backing.st_nlink!=0
        || backing.st_uid!=geteuid() || (backing.st_mode&0777)!=0500
        || backing.st_size!=I_Mortal_node_library_size
        || dlinfo(library,RTLD_DI_LINKMAP,&map)!=0 || !map || !map->l_name
        || strcmp(map->l_name,path)!=0 || dladdr1(symbol,&info,(void **)&definition,RTLD_DL_SYMENT)==0
        || !info.dli_fname || strcmp(info.dli_fname,path)!=0
        || (uintptr_t)info.dli_fbase!=(uintptr_t)map->l_addr
        || !definition || !info.dli_sname || strcmp(info.dli_sname,"_ZN4node5StartEiPPc")!=0
        || info.dli_saddr!=symbol || ELF64_ST_TYPE(definition->st_info)!=STT_FUNC
        || ELF64_ST_BIND(definition->st_info)!=STB_GLOBAL || !definition->st_size
        || (uintptr_t)symbol<(uintptr_t)map->l_addr
        || definition->st_value!=(uintptr_t)symbol-(uintptr_t)map->l_addr)return 0;
    uint64_t expected_offset=0;
    if(!node_symbol_file_offset(fd,&backing,definition->st_value,definition->st_size,&expected_offset))return 0;
    int maps_fd=open("/proc/self/maps",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(maps_fd<0)return 0;
    struct statfs filesystem;
    if(fstatfs(maps_fd,&filesystem)!=0 || filesystem.f_type!=PROC_SUPER_MAGIC){close(maps_fd);return 0;}
    FILE *maps=fdopen(maps_fd,"r");if(!maps){close(maps_fd);return 0;}
    char line[4096],permissions[5];unsigned lines=0;int found=0,valid=1;
    while(fgets(line,sizeof(line),maps)) {
        if(++lines>1024 || !strchr(line,'\n')){valid=0;break;}
        unsigned long long start,end,offset,inode;unsigned device_major,device_minor;
        if(sscanf(line,"%llx-%llx %4s %llx %x:%x %llu",&start,&end,permissions,&offset,&device_major,&device_minor,&inode)!=7
            || start>=end){valid=0;break;}
        if((uintptr_t)symbol>=start && (uintptr_t)symbol<end) {
            if(found || permissions[0]!='r' || permissions[2]!='x' || permissions[1]=='w' || permissions[3]!='p'
                || (unsigned)major(backing.st_dev)!=device_major || (unsigned)minor(backing.st_dev)!=device_minor
                || (unsigned long long)backing.st_ino!=inode
                || definition->st_size>end-(uintptr_t)symbol
                || offset>(uint64_t)backing.st_size || (uintptr_t)symbol-start>(uint64_t)backing.st_size-offset
                || offset+((uintptr_t)symbol-start)!=expected_offset){valid=0;break;}
            found=1;
        }
    }
    if(ferror(maps))valid=0;
    if(fclose(maps)!=0)valid=0;
    return valid && found && node_symbol_bytes_match(fd,symbol,expected_offset,definition->st_size);
}
#endif
