"""Bounded .NET build/publish input checks, not signing or runtime acceptance."""
import hashlib,importlib.util,os,stat,unicodedata
from pathlib import Path,PurePosixPath

spec=importlib.util.spec_from_file_location('dotnet_material_guard',Path(__file__).with_name('private_material.py'))
material=importlib.util.module_from_spec(spec);spec.loader.exec_module(material)
TEXT={'.json','.js','.mjs','.html','.css','.txt','.yaml','.yml','.toml','.conf','.ini','.xml','.config','.xaml','.svg'}
FORBIDDEN={'.env','.aws','.codex','.git','mapping.txt','mapping.xml','obfuscar.xml','credentials.json','secrets.json','id_rsa','id_ed25519'}
PRIVATE_SUFFIXES={'.pdb','.map','.key','.pem','.pfx','.p12','.jks','.keystore','.cs','.kt','.swift','.py','.pyc'}
PRIVATE_SOURCE_COMPONENTS=FORBIDDEN|{'protected security','private-review','credentials','secrets'}
MAX_SOURCE_FILE_BYTES=8*1024*1024
MAX_SOURCE_TOTAL_BYTES=128*1024*1024
MAX_PUBLISH_ENTRIES=20000
MAX_PUBLISH_DEPTH=32
MAX_PUBLISH_FILE_BYTES=256*1024*1024
MAX_PUBLISH_TOTAL_BYTES=512*1024*1024

def _require_local_path(path):
    if path.anchor.startswith(('//', chr(92) * 2)):
        raise ValueError('LOCAL_RELEASE_PATH_REQUIRED')


def _require_public_audit_path(path):
    material.assert_local_public_audit_path(path, PRIVATE_SOURCE_COMPONENTS)


def _metadata(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_nlink,
            getattr(info, 'st_file_attributes', 0))


def read_regular(path,limit,*,expected_metadata=None):
    path=Path(path).absolute()
    _require_local_path(path)
    material.assert_unlinked_audit_parents(path)
    info=path.lstat()
    if (stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400
            or path.resolve()!=path):
        raise ValueError('UNLINKED_INPUT_REQUIRED')
    if expected_metadata is not None and _metadata(info)!=expected_metadata:
        raise ValueError('PUBLISH_TREE_CHANGED_DURING_AUDIT')
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>limit
            or getattr(info,'st_file_attributes',0)&0x400):raise ValueError('BOUNDED_REGULAR_INPUT_REQUIRED')
    flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_CLOEXEC',0)|getattr(os,'O_BINARY',0)
    fd=os.open(path,flags)
    try:
        before=os.fstat(fd)
        cross=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_mode,st.st_nlink)
        identity=lambda st:cross(st)+(st.st_ctime_ns,)
        # Windows CRT fstat and path lstat have different ctime semantics.
        if cross(before)!=cross(info) or getattr(before,'st_file_attributes',0)&0x400:raise ValueError('INPUT_CHANGED')
        with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(limit+1)
        after=os.fstat(fd);linked=path.lstat()
        if (identity(before)!=identity(after) or cross(after)!=cross(linked)
                or expected_metadata is not None and _metadata(linked)!=expected_metadata
                or len(raw)!=before.st_size or len(raw)>limit or path.resolve()!=path
                or getattr(after,'st_file_attributes',0)&0x400 or getattr(linked,'st_file_attributes',0)&0x400):raise ValueError('INPUT_CHANGED')
    finally:os.close(fd)
    return raw

def audit_sources(manifest):
    _require_public_audit_path(Path(manifest).absolute())
    raw=read_regular(manifest,1024*1024)
    try:text=raw.decode('utf-8-sig').replace('\r\n','\n')
    except UnicodeError:raise ValueError('SOURCE_MANIFEST_INVALID') from None
    lines=text.removesuffix('\n').split('\n')
    if (not 1<=len(lines)<=4096 or any(
            not line or not Path(line).is_absolute()
            or any(unicodedata.category(char) in ('Cc','Cf','Cs','Zl','Zp') for char in line)
            for line in lines)):
        raise ValueError('SOURCE_MANIFEST_INVALID')
    paths=[Path(line) for line in lines]
    if len(set(paths))!=len(paths):raise ValueError('SOURCE_MANIFEST_INVALID')
    if any(path.suffix.lower()!='.cs' for path in paths):raise ValueError('CSHARP_SOURCE_REQUIRED')
    roster=[];total=0
    for path in paths:
        _require_public_audit_path(path)
    for path in paths:
        material.assert_unlinked_audit_parents(path)
        info=path.lstat()
        if (stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400
                or path.resolve()!=path):
            raise ValueError('UNLINKED_INPUT_REQUIRED')
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1
                or not 0<=info.st_size<=MAX_SOURCE_FILE_BYTES
                or getattr(info,'st_file_attributes',0)&0x400):
            raise ValueError('BOUNDED_REGULAR_INPUT_REQUIRED')
        total+=info.st_size
        if total>MAX_SOURCE_TOTAL_BYTES:raise ValueError('SOURCE_TOTAL_BOUNDS')
        roster.append((info.st_size,_metadata(info)))
    checked={}
    for line,path,(size,identity) in zip(lines,paths,roster):
        data=read_regular(path,size,expected_metadata=identity)
        material.assert_public_content(path.name,data)
        checked[hashlib.sha256(line.encode()).hexdigest()]=hashlib.sha256(data).hexdigest()
    if (read_regular(manifest,1024*1024)!=raw
            or any(path.resolve()!=path or _metadata(path.lstat())!=identity
                   for path,(_,identity) in zip(paths,roster))):
        raise ValueError('SOURCE_INPUTS_CHANGED_DURING_AUDIT')
    return {'scope':'csharp-source-input-check-only','files_checked':len(checked),'source_path_hash_to_content_hash':checked,'production_ready':False}

def _publish_entries(directory):
    # Recheck immediately before descent. Failed enumeration denies the audit.
    material.assert_unlinked_audit_parents(directory)
    info=directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:
        raise ValueError('PUBLISH_BOUNDS_OR_LINK')
    with os.scandir(directory) as entries:
        for entry in entries:
            path = directory / entry.name
            yield path
            if entry.is_dir(follow_symlinks=False):
                yield from _publish_entries(path)


def audit_publish(directory):
    directory=Path(directory).absolute()
    _require_public_audit_path(directory)
    try:
        material.assert_unlinked_audit_parents(directory)
        root_info=directory.lstat()
    except (FileNotFoundError, NotADirectoryError):
        raise ValueError('PUBLISH_DIRECTORY_REQUIRED') from None
    if (not stat.S_ISDIR(root_info.st_mode) or getattr(root_info,'st_file_attributes',0)&0x400
            or directory.resolve()!=directory):
        raise ValueError('PUBLISH_DIRECTORY_REQUIRED')
    root_identity=_metadata(root_info)

    def check_root():
        if _metadata(directory.lstat())!=root_identity or directory.resolve()!=directory:
            raise ValueError('PUBLISH_ROOT_CHANGED_DURING_AUDIT')

    checked={};text_checked=0;skipped_binary=0;count=0;total=0;all_bytes=0;observed={};canonical_names=set();files=[]
    for path in _publish_entries(directory):
        count+=1
        if (count>MAX_PUBLISH_ENTRIES or len(path.relative_to(directory).parts)>MAX_PUBLISH_DEPTH
                or path.is_symlink()):raise ValueError('PUBLISH_BOUNDS_OR_LINK')
        info=path.lstat()
        if getattr(info,'st_file_attributes',0)&0x400 or path.resolve()!=path:raise ValueError('PUBLISH_BOUNDS_OR_LINK')
        name=path.relative_to(directory).as_posix()
        material.assert_production_member_name(name)
        canonical=unicodedata.normalize('NFKC',name).casefold()
        if canonical in canonical_names:raise ValueError('PUBLISH_BOUNDS_OR_LINK')
        canonical_names.add(canonical)
        observed[name]=_metadata(info)
        parts=canonical.split('/')
        suffix=PurePosixPath(parts[-1]).suffix
        if any(p in PRIVATE_SOURCE_COMPONENTS or p.startswith('.env') for p in parts) or suffix in PRIVATE_SUFFIXES:
            raise ValueError('PRIVATE_OR_SOURCE_PUBLISH_FILE')
        if stat.S_ISDIR(info.st_mode):continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError('REGULAR_PUBLISH_FILE_REQUIRED')
        if not 0<=info.st_size<=MAX_PUBLISH_FILE_BYTES:raise ValueError('PUBLISH_FILE_BYTE_BOUNDS')
        all_bytes+=info.st_size
        if all_bytes>MAX_PUBLISH_TOTAL_BYTES:raise ValueError('PUBLISH_TOTAL_BYTE_BOUNDS')
        limit=8*1024*1024 if suffix in TEXT else MAX_PUBLISH_FILE_BYTES
        if info.st_size>limit:raise ValueError('BOUNDED_REGULAR_INPUT_REQUIRED')
        if suffix in TEXT:
            total+=info.st_size
            if total>128*1024*1024:raise ValueError('PUBLISH_TEXT_TOTAL_BOUNDS')
        files.append((path,name,suffix,info.st_size))
    check_root()
    for path,name,suffix,limit in files:
        relative=path.relative_to(directory)
        # Renaming known retired/diagnostic payloads as DLL/image/data files
        # cannot bypass their marker check. This is not full binary verification.
        data=read_regular(path,limit,expected_metadata=observed[name])
        material.assert_no_diagnostic_content(data)
        # Dependencies/native binaries require their separate transformed exact-
        # artifact review. Do not claim a text scan verifies their full contents.
        if suffix not in TEXT:
            skipped_binary+=1;continue
        material.assert_public_content(path.name,data);material.assert_encoded_public_content(data);text_checked+=1
        checked[hashlib.sha256(str(relative).encode()).hexdigest()]=hashlib.sha256(data).hexdigest()
    if not text_checked+skipped_binary:raise ValueError('PUBLISH_CONTENT_REQUIRED')
    check_root()
    after={}
    for count,path in enumerate(_publish_entries(directory),1):
        if (count>MAX_PUBLISH_ENTRIES or len(path.relative_to(directory).parts)>MAX_PUBLISH_DEPTH
                or path.is_symlink() or path.resolve()!=path):raise ValueError('PUBLISH_TREE_CHANGED_DURING_AUDIT')
        info=path.lstat();name=path.relative_to(directory).as_posix()
        if name in after:raise ValueError('PUBLISH_TREE_CHANGED_DURING_AUDIT')
        after[name]=_metadata(info)
    check_root()
    if after!=observed:raise ValueError('PUBLISH_TREE_CHANGED_DURING_AUDIT')
    return {'scope':'publish-text-and-private-filename-check-only','text_files_checked':text_checked,'binary_or_other_files_not_content_scanned':skipped_binary,'path_hash_to_content_hash':checked,'production_ready':False}
