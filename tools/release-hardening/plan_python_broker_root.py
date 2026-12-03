"""I_Mortal production-shaped manifest planning; never assembles or accepts code."""
import hashlib,importlib.util
from pathlib import Path,PurePosixPath
import re

def load(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

closure=load('I_Mortal_root_closure','python_broker_runtime_closure.py')
private=load('I_Mortal_root_members','private_material.py')
SUFFIX='.cpython-312-x86_64-linux-gnu.so'
EMPTY=('etc','proc','dev','tmp','state')
ROOTS={'opt','lib','lib64',*EMPTY}

def member(name,row,*,broker=False):
    private.assert_production_member_name(name)
    if (type(row) is not dict or set(row)!=({'sha256','size'} if broker else {'sha256','size','mode'})
        or type(row['sha256']) is not str or re.fullmatch('[a-f0-9]{64}',row['sha256']) is None
        or type(row['size']) is not int or not 0<=row['size']<=32*1024*1024
        or not broker and (type(row['mode']) is not int or row['mode'] not in (0o444,0o555))):
        raise ValueError('EXACT_READONLY_MEMBER_REQUIRED')
    if row['size']==0 and (broker or not name.startswith('opt/imortal-python31216/lib/python3.12/')
        or not name.endswith('/__init__.py') or row['sha256']!=hashlib.sha256(b'').hexdigest()
        or row.get('mode')!=0o444):
        raise ValueError('EMPTY_RUNTIME_PACKAGE_MARKER_REQUIRED')
    return dict(sha256=row['sha256'],size=row['size'],mode=0o444 if broker else row['mode'])

def plan(image,broker):
    if (type(image) is not dict or type(image.get('files')) is not dict
        or type(image.get('empty_directories')) is not list
        or len(image['empty_directories'])!=6 or set(image['empty_directories'])!=set(EMPTY)|{'test'}
        or not 1<=len(image['files'])<=2048 or type(broker) is not dict
        or type(broker.get('files')) is not dict):
        raise ValueError('EXPLICIT_DIAGNOSTIC_IMAGE_AND_BROKER_REQUIRED')
    names={name+SUFFIX for name in closure.MODULES}
    if set(broker['files'])!=names:raise ValueError('EXACT_CURRENT_BROKER_CLOSURE_REQUIRED')
    files={};retired=[]
    for name,row in image['files'].items():
        if type(name) is not str:raise ValueError('CANONICAL_IMAGE_MEMBER_REQUIRED')
        if name.startswith('opt/imortal-broker/'):
            if name[len('opt/imortal-broker/'):] not in names:raise ValueError('UNEXPECTED_OLD_BROKER_MEMBER')
            member(name,row);retired.append(name);continue
        if not name.startswith(('opt/imortal-python31216/','lib/x86_64-linux-gnu/','lib64/')):
            raise ValueError('UNEXPECTED_RUNTIME_MEMBER_ROOT')
        files[name]=member(name,row)
    if not retired:raise ValueError('PREVIOUS_BROKER_ROSTER_REQUIRED')
    for name,row in broker['files'].items():files['opt/imortal-broker/'+name]=member('opt/imortal-broker/'+name,row,broker=True)
    # A file cannot also be another member's directory, even with a matching hash.
    for name in files:
        if any(str(parent) in files for parent in PurePosixPath(name).parents):
            raise ValueError('FILE_DIRECTORY_COLLISION')
    required={'opt/imortal-python31216/bin/python3.12','opt/imortal-python31216/lib/libpython3.12.so.1.0',
              'lib64/ld-linux-x86-64.so.2','lib/x86_64-linux-gnu/libc.so.6',
              'opt/imortal-python31216/lib/python3.12/LICENSE.txt'}
    if not required.issubset(files):raise ValueError('REQUIRED_RUNTIME_MEMBERS_MISSING')
    if {name.split('/')[0] for name in files}|set(EMPTY)!=ROOTS:
        raise ValueError('EXACT_NATIVE_PRINCIPAL_ROOT_ROSTER_REQUIRED')
    return dict(title='I_Mortal production-shaped Python broker root plan',
        files=dict(sorted(files.items())),empty_directories=list(EMPTY),root_mode=0o555,
        root_entries=sorted(ROOTS),retired_broker_members=sorted(retired),
        current_broker_members=len(names),diagnostic_test_directory_removed=True,
        image_assembled=False,content_or_provenance_accepted=False,native_root_policy_runtime_verified=False,
        independent_bootstrap_accepted=False,production_ready=False,live_signing_enabled=False)
