"""Transactional managed publish transformation; never signs or approves it."""
import hashlib,importlib.util,json,os,shutil,stat,subprocess,sys,tempfile,re
from pathlib import Path

spec=importlib.util.spec_from_file_location('publish_content',Path(__file__).with_name('dotnet_release_inputs.py'))
content=importlib.util.module_from_spec(spec);spec.loader.exec_module(content)
PROFILES={'authentication-host':['IMortal.AccountAuthentication','IMortal.NativeDeviceSession','IMortal.NativeDeviceSession.Server','IMortal.AccountAuthentication.Host'],
          'desktop':['IMortal.DeviceKeys','IMortal.NativeDeviceSession','IMortal.WindowsDeviceHost'],
          'core':['I-Mortal.TrustBroker']}

def snapshot(root):
    root=Path(root).absolute()
    if root.resolve()!=root or not root.is_dir():raise ValueError('CANONICAL_PUBLISH_PATHS_REQUIRED')
    result={};total=0
    for count,path in enumerate(root.rglob('*'),1):
        if count>content.MAX_PUBLISH_ENTRIES or len(path.relative_to(root).parts)>content.MAX_PUBLISH_DEPTH:
            raise ValueError('PUBLISH_TOTAL_BOUNDS')
        if path.is_symlink():raise ValueError('UNLINKED_PUBLISH_INPUT_REQUIRED')
        info=path.lstat()
        if getattr(info,'st_file_attributes',0)&0x400 or path.resolve()!=path:raise ValueError('UNLINKED_PUBLISH_INPUT_REQUIRED')
        if stat.S_ISDIR(info.st_mode):continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or not 0<=info.st_size<=content.MAX_PUBLISH_FILE_BYTES:raise ValueError('BOUNDED_PUBLISH_INPUT_REQUIRED')
        total+=info.st_size
        if total>content.MAX_PUBLISH_TOTAL_BYTES or len(result)>=content.MAX_PUBLISH_ENTRIES:raise ValueError('PUBLISH_TOTAL_BOUNDS')
        digest=hashlib.sha256();read=0
        cross=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_mode,st.st_nlink)
        identity=lambda st:cross(st)+(st.st_ctime_ns,)
        flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_CLOEXEC',0)|getattr(os,'O_BINARY',0)
        fd=os.open(path,flags)
        try:
            before=os.fstat(fd)
            if cross(before)!=cross(info) or getattr(before,'st_file_attributes',0)&0x400:raise ValueError('PUBLISH_INPUT_CHANGED')
            with os.fdopen(os.dup(fd),'rb') as stream:
                for block in iter(lambda:stream.read(1024*1024),b''):
                    read+=len(block)
                    if read>info.st_size:raise ValueError('PUBLISH_INPUT_CHANGED')
                    digest.update(block)
            after=os.fstat(fd);linked=path.lstat()
            # Cross-API ctime differs on Windows; retain it on the same handle.
            if (read!=info.st_size or identity(before)!=identity(after)
                    or cross(after)!=cross(linked) or path.resolve()!=path
                    or getattr(after,'st_file_attributes',0)&0x400 or getattr(linked,'st_file_attributes',0)&0x400):raise ValueError('PUBLISH_INPUT_CHANGED')
        finally:os.close(fd)
        result[path.relative_to(root).as_posix()]=digest.hexdigest()
    return result

def transform(publish,profile,tool,framework,private_base,additional=None,tool_sha256=None):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    publish=Path(publish).absolute();private_base=Path(private_base).absolute()
    if profile not in PROFILES:raise ValueError('MANAGED_PROFILE_REQUIRED')
    if publish.resolve()!=publish or private_base.resolve()!=private_base:raise ValueError('CANONICAL_PUBLISH_PATHS_REQUIRED')
    if publish==private_base or publish in private_base.parents or private_base in publish.parents:raise ValueError('PRIVATE_MAPS_OUTSIDE_PUBLISH_REQUIRED')
    receipt='native-obfuscation-inventory.json'
    if (publish/receipt).exists():raise ValueError('FRESH_UNHARDENED_PUBLISH_REQUIRED')
    content.audit_publish(publish)
    if type(tool_sha256) is not str or not re.fullmatch('[0-9a-f]{64}',tool_sha256):raise ValueError('EXPLICIT_TRANSFORMER_PIN_REQUIRED')
    original=snapshot(publish)
    if any(name+'.dll' not in original for name in PROFILES[profile]):raise ValueError('MANAGED_PUBLISH_MODULES_REQUIRED')
    private_base.mkdir(mode=0o700,parents=True,exist_ok=True)
    private=Path(tempfile.mkdtemp(prefix='imortal-managed-private-',dir=private_base))
    source=private/'input';source.mkdir(mode=0o700)
    expected_inputs={}
    for name in original:
        p=Path(name)
        if p.suffix in ('.dll','.so','.dylib','.exe') or name.endswith(('.deps.json','.runtimeconfig.json')):
            target=source/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(publish/name,target)
            expected_inputs[name]=original[name]
    if snapshot(source)!=expected_inputs:raise ValueError('TRANSFORMATION_INPUT_COPY_MISMATCH')
    command=[sys.executable,'-I','-B','-X','pycache_prefix='+str(private/'cache'),str(Path(__file__).with_name('harden-native-dotnet.py')),
        '--source',str(source),'--output',str(private/'transformed'),'--private-work',str(private/'obfuscar'),
        '--tool',str(Path(tool).absolute()),'--tool-sha256',tool_sha256,'--framework',str(Path(framework).absolute()),'--profile',profile]
    if additional:command+=['--additional-framework',str(Path(additional).absolute())]
    with (private/'transform.log').open('x') as log:subprocess.run(command,check=True,stdout=log,stderr=subprocess.STDOUT,timeout=240)
    transformed=private/'transformed'
    inventory_data=content.read_regular(transformed/receipt,8*1024*1024)
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError('AMBIGUOUS_TRANSFORMATION_INVENTORY')
            result[key]=value
        return result
    def constant(_):raise ValueError('INVALID_TRANSFORMATION_INVENTORY')
    inventory=json.loads(inventory_data,object_pairs_hook=pairs,parse_constant=constant)
    if type(inventory) is not dict:raise ValueError('INVALID_TRANSFORMATION_INVENTORY')
    if (inventory.get('scope')!='unsigned-native-obfuscation-candidate-only'
            or inventory.get('tool')!='Obfuscar 2.2.50'
            or inventory.get('transformer_executable_sha256')!=tool_sha256
            or inventory.get('transformer_uses_retained_input_paths') is not True
            or inventory.get('captured_build_input_sha256')!=expected_inputs
            or any(inventory.get(flag) is not False for flag in (
                'contains_synthetic_test_assembly','private_maps_in_candidate',
                'transformed_runtime_tests_passed','hardware_attestation_verified',
                'release_approved','production_ready','live_signing_enabled'))):
        raise ValueError('TRANSFORMATION_INVENTORY_BINDING_MISMATCH')
    if inventory['profile']!=profile or set(inventory['modules'])!={n+'.dll' for n in PROFILES[profile]}:raise ValueError('TRANSFORMED_MODULE_SET_MISMATCH')
    if any(type(row) is not dict or set(row)!={'source','candidate'}
            or any(type(value) is not str or not re.fullmatch('[0-9a-f]{64}',value) for value in row.values())
            for row in inventory['modules'].values()):raise ValueError('INVALID_TRANSFORMED_MODULE_BINDING')
    holder=Path(tempfile.mkdtemp(prefix='.imortal-managed-publish-',dir=publish.parent));candidate=holder/'candidate';backup=holder/'original';moved=False;installed=False;preserve=False
    try:
        shutil.copytree(publish,candidate)
        expected=original.copy()
        for name,row in inventory['modules'].items():
            data=content.read_regular(transformed/name,256*1024*1024)
            if row['source']!=original[name] or hashlib.sha256(data).hexdigest()!=row['candidate']:raise ValueError('TRANSFORMED_MODULE_HASH_MISMATCH')
            (candidate/name).write_bytes(data)
            expected[name]=row['candidate']
        (candidate/receipt).write_bytes(inventory_data)
        expected[receipt]=hashlib.sha256(inventory_data).hexdigest()
        content.audit_publish(candidate)
        if snapshot(candidate)!=expected:raise ValueError('STAGED_PUBLISH_CONTENT_MISMATCH')
        if snapshot(publish)!=original:raise ValueError('PUBLISH_INPUT_CHANGED')
        # Preserve the holder before entering either rename: interruption can
        # occur after the syscall succeeds but before its Python flag is set.
        preserve=True
        os.replace(publish,backup);moved=True
        os.replace(candidate,publish);installed=True
        content.audit_publish(publish)
        if snapshot(publish)!=expected:raise ValueError('INSTALLED_PUBLISH_CONTENT_MISMATCH')
        preserve=False
    except BaseException:
        if moved or backup.exists():
            try:
                if snapshot(backup)!=original:raise ValueError('ORIGINAL_BACKUP_CHANGED')
                if installed:shutil.rmtree(publish)
                os.replace(backup,publish)
                preserve=False
            except BaseException:
                preserve=True
                raise ValueError('PUBLISH_ROLLBACK_REVIEW_REQUIRED') from None
        raise
    finally:
        if not preserve:shutil.rmtree(holder)
    return {'scope':'managed-publish-obfuscation-only','profile':profile,'transformed_modules':len(inventory['modules']),
            'private_maps_distributed':False,'release_approved':False,'production_ready':False,'live_signing_enabled':False}
