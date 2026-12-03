"""Offline x86-64 ELF DT_NEEDED candidate builder; never executes input files.

Only explicitly pinned runtime/component files and libraries from the supplied
public SDK are read. This does not cover dlopen resources, CA/NSS configuration,
kernel, bootstrap, package licensing/provenance or production authorization.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct

NAME=re.compile(r'[A-Za-z0-9_+.-]{1,160}\Z')
MAX=128*1024*1024

def read(path, *, max_bytes=MAX):
    if path.resolve()!=path:raise ValueError('CANONICAL_REGULAR_FILE_REQUIRED')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<=before.st_size<=max_bytes:
            raise ValueError('BOUNDED_REGULAR_FILE_REQUIRED')
        with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(before.st_size+1)
        after=os.fstat(fd);current=path.lstat()
        identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if len(raw)!=before.st_size or identity(before)!=identity(after) or identity(before)!=identity(current):
            raise ValueError('INPUT_CHANGED')
        return raw
    finally:os.close(fd)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def relative(name):
    if type(name) is not str:raise ValueError('RELATIVE_FILE_REQUIRED')
    p=PurePosixPath(name)
    if not name or p.is_absolute() or str(p)!=name or '..' in p.parts or '\\' in name:
        raise ValueError('RELATIVE_FILE_REQUIRED')
    return name

def library_name(name):
    if type(name) is not str or not NAME.fullmatch(name) or name in ('.','..'):
        raise ValueError('UNSAFE_LIBRARY_NAME')
    return name

def sdk_file(root,virtual):
    """Resolve SDK symlinks in the SDK namespace, including absolute targets."""
    if not virtual.startswith('/'):raise ValueError('ABSOLUTE_SDK_PATH_REQUIRED')
    pending=list(PurePosixPath(virtual).parts[1:]);parts=[];links=0
    while pending:
        part=pending.pop(0)
        if part in ('','.'):continue
        if part=='..':
            if not parts:raise ValueError('SDK_ESCAPE')
            parts.pop();continue
        path=root.joinpath(*parts,part)
        info=path.lstat()
        if stat.S_ISLNK(info.st_mode):
            links+=1
            if links>40:raise ValueError('SDK_LINK_CYCLE')
            target=os.readlink(path)
            if target.startswith('/'):parts=[]
            pending=list(PurePosixPath(target).parts[int(target.startswith('/')):])+pending
        else:
            if pending and not stat.S_ISDIR(info.st_mode):raise ValueError('SDK_PARENT_NOT_DIRECTORY')
            parts.append(part)
    path=root.joinpath(*parts)
    if path.resolve()!=path or not path.is_relative_to(root):raise ValueError('SDK_ESCAPE')
    return path

def metadata(path,expected_sha256):
    # Bind this stable read to the builder's prior pinned snapshot, not the path.
    if type(expected_sha256) is not str or re.fullmatch('[a-f0-9]{64}',expected_sha256) is None:
        raise ValueError('EXACT_ELF_SNAPSHOT_PIN_REQUIRED')
    # USN-9065-1 (2026-11-12): cached Noble libc6 2.39-0ubuntu8.9 is
    # older than the published 2.39-0ubuntu8.12 fix. Reject these identified
    # loader/libc/pthread bytes even in new closure candidates. Not a complete
    # vulnerability database or approval of any other artifact/version.
    # https://ubuntu.com/security/notices/USN-9065-1
    if expected_sha256 in (
            'c20a2dc8917c755f02b94049356320fe1f62ac7d9f8994731f807d9df39302da',
            '3a15d66867d83762c7f2f1e37359cb8f6c5743edb369c65285cb0b1c4f7498bf',
            '90491a21ce44efcf3bd4b65ec82501c091d7ebe7f8d9b341dd01d721001d9ecd'):
        raise ValueError('KNOWN_NATIVE_SECURITY_UPDATE_REQUIRED')
    raw=read(path)
    if sha(raw)!=expected_sha256:raise ValueError('ELF_METADATA_SNAPSHOT_CHANGED')
    if (len(raw)<64 or raw[:7]!=b'\x7fELF\x02\x01\x01'
            or struct.unpack_from('<H',raw,16)[0] not in (2,3)
            or struct.unpack_from('<H',raw,18)[0]!=62
            or struct.unpack_from('<I',raw,20)[0]!=1):
        raise ValueError('ELF_PLATFORM_REQUIRED')
    phoff=struct.unpack_from('<Q',raw,32)[0]
    phsize,phnum=struct.unpack_from('<HH',raw,54)
    if phsize!=56 or not 1<=phnum<=256 or phoff<64 or phoff+56*phnum>len(raw):
        raise ValueError('BOUNDED_ELF_HEADERS_REQUIRED')
    loads=[];dynamic=None;interpreter=None
    for index in range(phnum):
        kind,flags,offset,address,physical,size,memory,alignment=struct.unpack_from('<IIQQQQQQ',raw,phoff+index*56)
        if offset+size>len(raw) or address+memory>1<<64:
            raise ValueError('BOUNDED_ELF_SEGMENT_REQUIRED')
        if kind==1:
            if size>memory:raise ValueError('BOUNDED_ELF_SEGMENT_REQUIRED')
            loads.append((address,offset,size))
        elif kind==2:
            if dynamic is not None or not 16<=size<=1048576 or size%16:
                raise ValueError('BOUNDED_ELF_DYNAMIC_REQUIRED')
            dynamic=(offset,size)
        elif kind==3:
            if interpreter is not None or not 2<=size<=256:
                raise ValueError('UNREVIEWED_INTERPRETER')
            value=raw[offset:offset+size]
            if value!=b'/lib64/ld-linux-x86-64.so.2\0':raise ValueError('UNREVIEWED_INTERPRETER')
            interpreter='/lib64/ld-linux-x86-64.so.2'
    if dynamic is None:
        if interpreter is not None:raise ValueError('BOUNDED_ELF_DYNAMIC_REQUIRED')
        return dict(needed=[],soname=None,interpreter=None)
    tags={};needed=[];terminated=False
    for pos in range(dynamic[0],sum(dynamic),16):
        tag,value=struct.unpack_from('<qQ',raw,pos)
        if tag==0:terminated=True;break
        if tag in (15,29):raise ValueError('ELF_SEARCH_PATH_REVIEW_REQUIRED')
        if tag==1:
            needed.append(value)
            if len(needed)>256:raise ValueError('ELF_GRAPH_LIMIT')
        elif tag in (5,10,14):
            if tag in tags:raise ValueError('AMBIGUOUS_ELF_DYNAMIC_FIELD')
            tags[tag]=value
    if not terminated or 5 not in tags or 10 not in tags or not 1<=tags[10]<=1048576:
        raise ValueError('BOUNDED_ELF_STRTAB_REQUIRED')
    address,size=tags[5],tags[10]
    mapped=[offset+(address-base) for base,offset,length in loads
            if base<=address and address+size<=base+length]
    if len(mapped)!=1:raise ValueError('AMBIGUOUS_ELF_STRTAB')
    table=raw[mapped[0]:mapped[0]+size]
    def name(offset):
        if offset>=len(table):raise ValueError('UNSAFE_LIBRARY_NAME')
        end=table.find(b'\0',offset,min(len(table),offset+161))
        if end<0:raise ValueError('UNSAFE_LIBRARY_NAME')
        try:value=table[offset:end].decode('ascii','strict')
        except UnicodeError:raise ValueError('UNSAFE_LIBRARY_NAME') from None
        return library_name(value)
    return dict(needed=[name(offset) for offset in needed],
                soname=name(tags[14]) if 14 in tags else None,
                interpreter=interpreter)


def document(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=4*1024*1024:
        raise ValueError('BOUNDED_INVENTORY_JSON_REQUIRED')
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise ValueError('DUPLICATE_INVENTORY_FIELD')
            value[key]=item
        return value
    def constant(_):raise ValueError('NONFINITE_INVENTORY_FIELD')
    value=json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)
    if type(value) is not dict:raise ValueError('INVENTORY_OBJECT_REQUIRED')
    return value


def inventory(root,pins):
    actual={};expected=pins['files']
    if type(expected) is not dict or not 1<=len(expected)<=4096:raise ValueError('BOUNDED_INVENTORY_REQUIRED')
    for p in root.rglob('*'):
        if p.is_symlink():raise ValueError('INPUT_LINK_DENIED')
        if p.is_file():actual[p.relative_to(root).as_posix()]=p
        elif not p.is_dir():raise ValueError('INPUT_SPECIAL_FILE_DENIED')
    if set(actual)!=set(expected):raise ValueError('EXACT_INPUT_FILES_REQUIRED')
    for name,p in actual.items():
        relative(name);pin=expected[name]
        digest=pin['sha256'] if type(pin) is dict else pin
        if sha(read(p))!=digest:raise ValueError('INPUT_HASH_MISMATCH')
    return actual

def build(*,runtime,runtime_inventory,components,component_manifest,sdk,output):
    if os.name!='posix':raise ValueError('LINUX_BUILD_REQUIRED')
    for p in (runtime,runtime_inventory,components,component_manifest,sdk,output):
        if not p.is_absolute() or p.resolve()!=p:raise ValueError('CANONICAL_PATH_REQUIRED')
    if output.exists() or not output.parent.is_dir():raise ValueError('FRESH_OUTPUT_REQUIRED')
    for source in (runtime,components,sdk):
        if output.is_relative_to(source) or source.is_relative_to(output):raise ValueError('SEPARATE_OUTPUT_REQUIRED')
    pin_inputs={runtime_inventory:read(runtime_inventory),component_manifest:read(component_manifest)}
    sources={};seed_files=[]
    for folder,receipt in ((runtime,runtime_inventory),(components,component_manifest)):
        files=inventory(folder,document(pin_inputs[receipt]))
        for p in files.values():
            raw=read(p);sources[p]=sha(raw)
            if raw[:4]==b'\x7fELF':seed_files.append(p)
    if not seed_files:raise ValueError('ELF_INPUTS_REQUIRED')
    details={p:metadata(p,sources[p]) for p in seed_files};internal={}
    for p,row in details.items():
        if row['soname']:
            name=row['soname']
            if name in internal and sources[internal[name]]!=sources[p]:raise ValueError('SONAME_COLLISION')
            internal[name]=p
    queue=list(seed_files);resolved={};edges={};loader=None
    while queue:
        p=queue.pop(0);row=details[p];edges[str(p)]=list(row['needed'])
        wanted=list(row['needed'])
        if row['interpreter']:
            loader=row['interpreter'];wanted.append(PurePosixPath(loader).name)
        for name in wanted:
            if name in internal:continue
            if name in resolved:continue
            candidates=[]
            virtuals=[loader] if loader and name==PurePosixPath(loader).name else [d+'/'+name for d in ('/lib/x86_64-linux-gnu','/usr/lib/x86_64-linux-gnu','/lib64','/usr/lib64')]
            for virtual in virtuals:
                try:found=sdk_file(sdk,virtual)
                except FileNotFoundError:continue
                raw=read(found)
                if raw[:4]!=b'\x7fELF':raise ValueError('SDK_LIBRARY_NOT_ELF')
                candidates.append((found,sha(raw)))
            if not candidates:raise ValueError('SDK_LIBRARY_MISSING:'+name)
            if len({pin for _,pin in candidates})!=1:raise ValueError('SDK_LIBRARY_AMBIGUOUS')
            found,pin=candidates[0];resolved[name]=found;sources[found]=pin
            if found not in details:details[found]=metadata(found,pin);queue.append(found)
            if len(details)>512:raise ValueError('ELF_GRAPH_LIMIT')
    # Recheck all inputs before publishing any library bytes.
    for p,pin in sources.items():
        if sha(read(p))!=pin:raise ValueError('INPUT_CHANGED')
    output.mkdir(mode=0o700);lib=output/'lib';lib.mkdir(mode=0o755)
    files={}
    for name,p in sorted(resolved.items()):
        raw=read(p)
        if sha(raw)!=sources[p]:raise ValueError('INPUT_CHANGED')
        target=lib/name;target.write_bytes(raw);target.chmod(0o555)
        files['lib/'+name]=dict(sha256=sha(raw),bytes=len(raw),sdk_path=p.relative_to(sdk).as_posix())
    for p,pin in sources.items():
        if sha(read(p))!=pin:raise ValueError('INPUT_CHANGED')
    if any(read(p)!=raw for p,raw in pin_inputs.items()):raise ValueError('INVENTORY_CHANGED')
    result=dict(scope='unsigned-static-elf-dependency-candidate-not-complete-runtime',
        seed_elf_files=len(seed_files),total_elf_files=len(details),libraries=files,
        interpreter=loader,internal_sonames=sorted(internal),static_needed_graph_resolved=True,
        input_inventory_sha256={str(p):sha(raw) for p,raw in pin_inputs.items()},
        input_files_rechecked=len(sources),implicit_host_fallback=False,input_binaries_executed=False,
        dynamic_dlopen_resources_accepted=False,ca_nss_configuration_accepted=False,
        package_licenses_and_provenance_accepted=False,complete_runtime_accepted=False,
        hardware_attestation_verified=False,release_approved=False,production_ready=False,live_signing_enabled=False)
    (output/'closure.json').write_text(json.dumps(result,indent=2)+'\n')
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','runtime-inventory','components','component-manifest','sdk','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    try:
        result=build(**vars(parser.parse_args()))
        print(json.dumps(dict(libraries=len(result['libraries']),seed_elf_files=result['seed_elf_files'],production_ready=False)))
    except (OSError,ValueError,KeyError,TypeError,struct.error):
        raise SystemExit('ELF_CLOSURE_FAILED; any staging remains unapproved') from None
