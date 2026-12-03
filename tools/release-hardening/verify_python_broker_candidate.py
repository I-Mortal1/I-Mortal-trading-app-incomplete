"""I_Mortal offline diagnostic candidate checker; never loads extensions."""
import hashlib,importlib.util,json,re,stat
from pathlib import Path

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(filename))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

closure_tool=load('broker_closure','python_broker_runtime_closure.py')
reader=load('public_snapshot','assemble_receiver_roots.py')
SUFFIX='.cpython-312-x86_64-linux-gnu.so'
FLAGS=('python_stdlib_and_elf_dependencies_packaged','complete_application_package',
       'full_identifier_obfuscation','production_ready','live_signing_enabled')
PLATFORMS=('windows','linux','android','ios','macos','browser')

def validate_profile(m,closure):
    fields={'title','files','first_party_import_graph','first_party_source_sha256',
            'elf_needed','first_party_module_closure_native_only',
            'software_checks_before_strip','software_checks_after_strip','compiler_warnings',
            'platform_acceptance',*FLAGS}
    if type(m) is not dict or set(m)!=fields:
        raise ValueError('EXACT_BROKER_CANDIDATE_PROFILE_REQUIRED')
    if (type(m['title']) is not str or not m['title'].startswith('I_Mortal ')
            or any(m[k] is not False for k in FLAGS)
            or m['first_party_module_closure_native_only'] is not True
            or type(m['platform_acceptance']) is not dict
            or set(m['platform_acceptance'])!=set(PLATFORMS)
            or any(v is not False for v in m['platform_acceptance'].values())):
        raise ValueError('UNACCEPTED_DIAGNOSTIC_PROFILE_REQUIRED')
    if (type(m['compiler_warnings']) is not int or m['compiler_warnings']!=0
            or any(type(m[k]) is not int or not 1<=m[k]<=4096
                   for k in ('software_checks_before_strip','software_checks_after_strip'))
            or m['software_checks_before_strip']!=m['software_checks_after_strip']):
        raise ValueError('EXACT_SOFTWARE_DIAGNOSTIC_COUNTS_REQUIRED')
    if (m['first_party_import_graph']!=closure['imports']
            or m['first_party_source_sha256']!=closure['source_sha256']):
        raise ValueError('CURRENT_BROKER_SOURCE_BINDING_REQUIRED')
    names=set(closure['modules'])
    if (type(m['files']) is not dict or set(m['files'])!={n+SUFFIX for n in names}
            or m['elf_needed']!={n:['libc.so.6'] for n in names}):
        raise ValueError('EXACT_BROKER_ABI_CLOSURE_REQUIRED')
    for row in m['files'].values():
        if (type(row) is not dict or set(row)!={'sha256','size'}
                or type(row['sha256']) is not str or not re.fullmatch('[a-f0-9]{64}',row['sha256'])
                or type(row['size']) is not int or not 64<=row['size']<=8*1024*1024):
            raise ValueError('BOUNDED_BROKER_MEMBER_REQUIRED')
    return True

def verify(folder,manifest_pin,source):
    folder=Path(folder);source=Path(source)
    if not folder.is_absolute() or folder.resolve(strict=True)!=folder:
        raise ValueError('CANONICAL_BROKER_CANDIDATE_REQUIRED')
    if type(manifest_pin) is not str or not re.fullmatch('[a-f0-9]{64}',manifest_pin):
        raise ValueError('EXACT_BROKER_MANIFEST_PIN_REQUIRED')
    raw=reader.read(folder/'manifest.json',1024*1024)
    if hashlib.sha256(raw).hexdigest()!=manifest_pin:
        raise ValueError('BROKER_MANIFEST_PIN_MISMATCH')
    m=json.loads(raw);closure=closure_tool.inspect(source)
    validate_profile(m,closure)
    members=list(folder.iterdir())
    if {p.name for p in members}!=set(m['files'])|{'manifest.json'}:
        raise ValueError('EXACT_BROKER_MEMBER_INVENTORY_REQUIRED')
    for p in members:
        if p.is_symlink() or not stat.S_ISREG(p.lstat().st_mode):
            raise ValueError('REGULAR_BROKER_MEMBERS_REQUIRED')
    for name,row in m['files'].items():
        data=reader.read(folder/name,8*1024*1024)
        if len(data)!=row['size'] or hashlib.sha256(data).hexdigest()!=row['sha256']:
            raise ValueError('BROKER_MEMBER_MISMATCH')
    if reader.read(folder/'manifest.json',1024*1024)!=raw or closure_tool.inspect(source)!=closure:
        raise ValueError('BROKER_INPUTS_CHANGED')
    return dict(title='I_Mortal offline broker candidate content verification',files_verified=len(m['files']),
        manifest_sha256=manifest_pin,candidate_code_loaded=False,software_counts_independently_proven=False,
        runtime_dependencies_packaged=False,production_ready=False,live_signing_enabled=False)
