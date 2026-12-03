"""I_Mortal bounded offline ELF startup inventory. Never executes input bytes.

Counts possible initialization/resolver surfaces, not execution order or trust.
Not an admission authority, model tool, secret reader or production launcher.
"""
import struct

MAX=128*1024*1024

def inspect(raw):
    if type(raw) is not bytes or not 64<=len(raw)<=MAX:raise ValueError('BOUNDED_ELF_REQUIRED')
    def bounds(offset,size):
        if offset<0 or size<0 or offset>len(raw) or size>len(raw)-offset:raise ValueError('ELF_RANGE_INVALID')
        return raw[offset:offset+size]
    h=struct.unpack('<16sHHIQQQIHHHHHH',bounds(0,64))
    ident,kind,machine,version,_,phoff,shoff,_,ehsize,phsize,phnum,shsize,shnum,_=h
    if ident[:7]!=b'\x7fELF\x02\x01\x01' or kind not in (2,3) or machine!=62 or version!=1 or ehsize!=64:
        raise ValueError('ELF_X64_LE_REQUIRED')
    if phsize!=56 or not 1<=phnum<=128:raise ValueError('ELF_PROGRAM_TABLE_INVALID')
    bounds(phoff,phsize*phnum)
    segments=[]
    for i in range(phnum):
        row=struct.unpack('<IIQQQQQQ',bounds(phoff+i*56,56))
        typ,flags,offset,address,_,size,memory,_=row
        bounds(offset,size)
        if size>memory or address+memory>2**64:raise ValueError('ELF_SEGMENT_INVALID')
        segments.append(row)
    def virtual(address,size,executable=False):
        matches=[]
        for typ,flags,offset,start,_,filesize,_,_ in segments:
            if typ==1 and address>=start and address-start<=filesize and size<=filesize-(address-start):
                if executable and not flags&1:continue
                matches.append(offset+address-start)
        if len(matches)!=1:raise ValueError('ELF_VIRTUAL_RANGE_AMBIGUOUS')
        return bounds(matches[0],size)
    interpreter=None
    for typ,_,offset,_,_,size,_,_ in segments:
        if typ==3:
            value=bounds(offset,size)
            if interpreter is not None or not 2<=size<=256 or value[-1:]!=b'\0' or b'\0' in value[:-1]:raise ValueError('ELF_INTERPRETER_INVALID')
            interpreter=value[:-1].decode('ascii')
            if interpreter!='/lib64/ld-linux-x86-64.so.2':raise ValueError('ELF_INTERPRETER_UNREVIEWED')
    dynamic=[s for s in segments if s[0]==2]
    if len(dynamic)>1:raise ValueError('ELF_DYNAMIC_AMBIGUOUS')
    tags={}
    if dynamic:
        segment=dynamic[0];offset,size=segment[2],segment[5]
        if not size or size%16 or size//16>4096:raise ValueError('ELF_DYNAMIC_INVALID')
        ended=False
        for pos in range(offset,offset+size,16):
            tag,value=struct.unpack('<qQ',bounds(pos,16))
            if ended:
                if tag or value:raise ValueError('ELF_DYNAMIC_TRAILING_DATA')
                continue
            if tag==0:
                if value:raise ValueError('ELF_DYNAMIC_NULL_INVALID')
                ended=True;continue
            tags.setdefault(tag,[]).append(value)
        if not ended:raise ValueError('ELF_DYNAMIC_UNTERMINATED')
    def single(tag,default=0):
        values=tags.get(tag,[])
        if len(values)>1:raise ValueError('ELF_DYNAMIC_DUPLICATE')
        return values[0] if values else default
    needed=[]
    if 1 in tags:
        strings_size=single(10)
        if not 1<=strings_size<=16*1024*1024:raise ValueError('ELF_STRINGS_INVALID')
        strings=virtual(single(5),strings_size)
        for index in tags[1]:
            if index>=len(strings):raise ValueError('ELF_NEEDED_INVALID')
            end=strings.find(b'\0',index,min(len(strings),index+161))
            if end<0:raise ValueError('ELF_NEEDED_INVALID')
            value=strings[index:end].decode('ascii')
            if not value or value in ('.','..') or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+.-' for c in value):raise ValueError('ELF_NEEDED_INVALID')
            needed.append(value)
        if len(needed)>128 or len(set(needed))!=len(needed):raise ValueError('ELF_NEEDED_INVALID')
    arrays={}
    for label,address_tag,size_tag in [('preinit',32,33),('init',25,27),('fini',26,28)]:
        address,size=single(address_tag),single(size_tag)
        if (address_tag in tags)!=(size_tag in tags) or size%8 or size>65536:raise ValueError('ELF_INIT_ARRAY_INVALID')
        if size:virtual(address,size)
        arrays[label+'_array_slots']=size//8
    for tag in (12,13):
        address=single(tag)
        if address:virtual(address,1,True)
    ifunc=irelative=0;dynsym_seen=False
    sections_known=bool(shoff and shnum)
    if bool(shoff)!=bool(shnum) or shnum>16384 or (shnum and shsize!=64):raise ValueError('ELF_SECTION_TABLE_INVALID')
    if shnum:
        bounds(shoff,shsize*shnum)
        for i in range(shnum):
            s=struct.unpack('<IIQQQQIIQQ',bounds(shoff+i*64,64))
            typ,offset,size,entry_size=s[1],s[4],s[5],s[9]
            if typ==8:continue  # SHT_NOBITS is not file-backed.
            bounds(offset,size)
            if typ not in (11,4,9):continue
            if typ==11:dynsym_seen=True
            expected=24 if typ in (11,4) else 16
            if entry_size!=expected or size%entry_size or size//entry_size>1000000:raise ValueError('ELF_SYMBOL_OR_RELOCATION_INVALID')
            for pos in range(offset,offset+size,entry_size):
                if typ==11:ifunc+=(raw[pos+4]&15)==10
                else:irelative+=(struct.unpack_from('<Q',raw,pos+8)[0]&0xffffffff)==37
    stack=[s for s in segments if s[0]==0x6474e551]
    if len(stack)>1:raise ValueError('ELF_STACK_AMBIGUOUS')
    return dict(elf_type='DYN' if kind==3 else 'EXEC',interpreter=interpreter,needed=needed,
        dynamic=bool(dynamic),init_function_present=bool(single(12)),fini_function_present=bool(single(13)),
        **arrays,section_inventory_available=sections_known,
        dynamic_ifunc_symbols=ifunc if dynsym_seen else None,
        irelative_relocations=irelative if sections_known else None,
        executable_stack=bool(stack[0][1]&1) if stack else None,
        writable_executable_load_segments=sum(s[0]==1 and (s[1]&3)==3 for s in segments),
        relro_present=any(s[0]==0x6474e552 for s in segments),
        bind_now=24 in tags or bool(single(30)&8) or bool(single(0x6ffffffb)&1),
        text_relocations=22 in tags or bool(single(30)&4),
        custom_search_path=15 in tags or 29 in tags,
        resolver_coverage_complete=False,production_admitted=False)
