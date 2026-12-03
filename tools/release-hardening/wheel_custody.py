"""Operator-only closed native-host wheel verification; no installation/approval."""
import base64,configparser,csv,hashlib,importlib.util,io,os,re,stat,zipfile
from pathlib import Path,PurePosixPath
from email.parser import BytesParser
spec=importlib.util.spec_from_file_location('wheel_private_material',Path(__file__).with_name('private_material.py'))
material=importlib.util.module_from_spec(spec);spec.loader.exec_module(material)
MEMBER_LIMIT=32*1024*1024
TOTAL_LIMIT=256*1024*1024
WHEEL_LIMIT=128*1024*1024
METADATA=frozenset(('METADATA','WHEEL','entry_points.txt','top_level.txt','RECORD'))

def name(value):
    if type(value) is not str or not value or len(value)>512 or '\\' in value or any(ord(c)<32 for c in value) or PurePosixPath(value).is_absolute() or any(p in ('','.','..') for p in value.split('/')):
        raise ValueError('CANONICAL_WHEEL_MEMBER_REQUIRED')
    return value

def read_regular(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 1<=before.st_size<=WHEEL_LIMIT:
            raise ValueError('BOUNDED_REGULAR_WHEEL_REQUIRED')
        with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(WHEEL_LIMIT+1)
        after=os.fstat(fd)
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or len(raw)!=before.st_size:
            raise ValueError('WHEEL_CHANGED_DURING_REVIEW')
        return raw
    finally:os.close(fd)

def verify(path,reports):
    if type(reports) is not dict or not 1<=len(reports)<=256:
        raise ValueError('NATIVE_CUSTODY_REPORTS_REQUIRED')
    expected={}
    for key,report in reports.items():
        name(key)
        if not key.endswith('.so') or '.dist-info' in key or type(report) is not dict or report.get('no_known_forbidden_symbols') is not True or type(report.get('artifact_sha256')) is not str or not re.fullmatch('[0-9a-f]{64}',report['artifact_sha256']):
            raise ValueError('HASH_BOUND_NATIVE_CUSTODY_REPORT_REQUIRED')
        expected[key]=report['artifact_sha256']
    raw=read_regular(path);members={};total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist()
        if not 1<=len(infos)<=512:raise ValueError('WHEEL_MEMBER_LIMIT')
        for info in infos:
            key=name(info.filename);mode=info.external_attr>>16
            if info.orig_filename!=info.filename or key in members or info.is_dir() or stat.S_IFMT(mode) not in (0,stat.S_IFREG) or info.flag_bits&1 or info.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) or not 0<=info.file_size<=MEMBER_LIMIT:
                raise ValueError('UNSAFE_OR_DUPLICATE_WHEEL_MEMBER')
            total+=info.file_size
            if total>TOTAL_LIMIT:raise ValueError('WHEEL_EXPANSION_LIMIT')
            # Closed member names are checked before decompression.
            parts=PurePosixPath(key).parts
            metadata=len(parts)==2 and parts[0].endswith('.dist-info') and parts[1] in METADATA
            if key not in expected and not metadata:raise ValueError('UNEXPECTED_WHEEL_MEMBER')
            data=archive.read(info)
            if len(data)!=info.file_size:raise ValueError('WHEEL_MEMBER_SIZE_MISMATCH')
            material.assert_public_content(key,data);members[key]=data
    roots={PurePosixPath(key).parts[0] for key in members if key not in expected}
    if len(roots)!=1:raise ValueError('EXACT_WHEEL_METADATA_ROOT_REQUIRED')
    root=roots.pop();closed=set(expected)|{root+'/'+n for n in METADATA}
    if set(members)!=closed:raise ValueError('EXACT_WHEEL_PAYLOAD_REQUIRED')
    if root!='imortal_linux_host-0.1.0.dist-info':raise ValueError('FIXED_HOST_DISTRIBUTION_REQUIRED')
    metadata=BytesParser().parsebytes(members[root+'/METADATA'])
    if metadata.get_all('Name')!=['imortal-linux-host'] or metadata.get_all('Version')!=['0.1.0']:
        raise ValueError('FIXED_HOST_METADATA_REQUIRED')
    entry=configparser.ConfigParser(interpolation=None)
    entry.read_string(members[root+'/entry_points.txt'].decode('utf-8'))
    if entry.defaults() or entry.sections()!=['console_scripts'] or dict(entry['console_scripts'])!={'imortal-linux-host':'imortal_host:run_cli'}:
        raise ValueError('FIXED_NATIVE_HOST_ENTRYPOINT_REQUIRED')
    for key,digest in expected.items():
        if hashlib.sha256(members[key]).hexdigest()!=digest:raise ValueError('WHEEL_NATIVE_BYTES_NOT_INSPECTED')
    record=root+'/RECORD';seen=set()
    for row in csv.reader(io.StringIO(members[record].decode('utf-8'),newline='')):
        if len(row)!=3 or row[0] not in members or row[0] in seen:raise ValueError('EXACT_WHEEL_RECORD_REQUIRED')
        key,checksum,size=row;seen.add(key)
        if key==record:
            if checksum or size:raise ValueError('SELF_REFERENTIAL_WHEEL_RECORD_DENIED')
        else:
            data=members[key];encoded=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
            if checksum!='sha256='+encoded or size!=str(len(data)):raise ValueError('WHEEL_RECORD_HASH_OR_SIZE_MISMATCH')
    if seen!=closed:raise ValueError('INCOMPLETE_WHEEL_RECORD')
    return dict(scope='closed-wheel-native-byte-binding-not-release-acceptance',wheel_sha256=hashlib.sha256(raw).hexdigest(),files_verified=len(members),native_files_verified=len(expected),native_artifacts=expected,record_verified=True,production_ready=False,live_signing_enabled=False)

def verify_snapshot(path,report):
    if hashlib.sha256(read_regular(path)).hexdigest()!=report['wheel_sha256']:
        raise ValueError('WHEEL_CHANGED_AFTER_INSPECTION')

