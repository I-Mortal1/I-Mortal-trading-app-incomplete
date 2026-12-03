"""Offline multi-root receiver candidate; never deploys or approves a release.

Preserves incompatible Python/Node library closures in separate roots. Directory
separation is NOT kernel isolation. A static archive remains a build input, not
an executable production launcher. No production authority stubs are generated.
"""
import argparse,hashlib,json,os,re,stat,subprocess,tempfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[2]
PLAN='deployment/production-completion/receiver-image-assembly.pending.json'
ROLES={
 'native_bootstrap_factory_archive':'build-inputs/native/receiver-bootstrap.a',
 'compiled_principal_resolver':'roots/python/opt/imortal-components/application/imortal_model_principal.cpython-312-x86_64-linux-gnu.so',
 'compiled_projection_issuer':'roots/python/opt/imortal-components/application/imortal_principal_projection.cpython-312-x86_64-linux-gnu.so',
 'transformed_native_driver':'roots/node/opt/imortal-receiver/components/local-trading-agent/src/model-receiver-native-driver.mjs',
 'transformed_lease_bridge':'roots/node/opt/imortal-receiver/components/local-trading-agent/src/model-receiver-lease-bridge.mjs',
 'transformed_principal_binding':'roots/node/opt/imortal-receiver/components/local-trading-agent/src/model-receiver-principal-binding.mjs',
}
HEX=re.compile(r'[a-f0-9]{64}\Z')

def name(value):
    if type(value) is not str or not value or '\\' in value or ':' in value:raise ValueError('RELATIVE_PUBLIC_PATH_REQUIRED')
    p=PurePosixPath(value)
    if p.is_absolute() or str(p)!=value or '..' in p.parts or any(v.lower() in
            ('.git','.env','credentials','secrets','private-review','protected security','node_modules','__pycache__','tests') for v in p.parts):raise ValueError('RELATIVE_PUBLIC_PATH_REQUIRED')
    return value

def read(path,maximum=128*1024*1024):
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:raise ValueError('CANONICAL_PUBLIC_FILE_REQUIRED')
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<=before.st_size<=maximum:raise ValueError('BOUNDED_REGULAR_FILE_REQUIRED')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0))
    try:
        opened=os.fstat(fd)
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(maximum+1)
        identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        # Windows named stat and descriptor stat expose different ctime
        # semantics on some CPython/NTFS combinations. Require stable full
        # identities WITH ctime within each API, plus identical file identity,
        # permissions, link count, size and mtime across both APIs.
        cross=identity(before)[:-1]==identity(opened)[:-1]
        if os.name!='nt':cross=cross and before.st_ctime_ns==opened.st_ctime_ns
        if (len(raw)!=before.st_size or not cross or identity(opened)!=identity(os.fstat(fd))
                or identity(before)!=identity(path.lstat()) or path.resolve()!=path):raise ValueError('INPUT_CHANGED')
        return raw
    finally:os.close(fd)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def pinned(path,pin):
    if type(pin) is not str or not HEX.fullmatch(pin):raise ValueError('EXACT_SHA256_REQUIRED')
    raw=read(path)
    if sha(raw)!=pin:raise ValueError('INPUT_PIN_MISMATCH')
    return raw

def add(entries,destination,source,pin):
    name(destination);pinned(source,pin)
    if destination in entries:
        if entries[destination][1]!=pin:raise ValueError('DESTINATION_COLLISION')
        return False
    entries[destination]=(source,pin);return True

def tree(root,rows,empty=()):
    expected=set(empty)
    for n in (*rows,*empty):expected.update(p.as_posix() for p in PurePosixPath(n).parents if str(p)!='.')
    files=set();directories=set()
    for path in root.rglob('*'):
        s=path.lstat();n=path.relative_to(root).as_posix()
        if stat.S_ISDIR(s.st_mode):
            if stat.S_IMODE(s.st_mode)!=0o555:raise ValueError('WRITABLE_DIRECTORY')
            directories.add(n)
        elif stat.S_ISREG(s.st_mode) and s.st_nlink==1:
            if n not in rows or sha(read(path))!=rows[n]['sha256'] or s.st_size!=rows[n]['size'] or stat.S_IMODE(s.st_mode)!=rows[n]['mode']:raise ValueError('READBACK_MISMATCH')
            files.add(n)
        else:raise ValueError('LINK_OR_SPECIAL_FILE')
    if files!=set(rows) or directories!=expected or stat.S_IMODE(root.stat().st_mode)!=0o555:raise ValueError('EXACT_TREE_REQUIRED')

def stage(entries,root,empty=()):
    for n,(p,h) in entries.items():name(n);pinned(p,h)
    for n in empty:name(n)
    root.mkdir();rows={}
    for n,(p,h) in sorted(entries.items()):
        raw=pinned(p,h);target=root/n;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        mode=0o555 if raw.startswith(b'\x7fELF') else 0o444;target.chmod(mode);rows[n]=dict(sha256=h,size=len(raw),mode=mode)
    for n in empty:(root/n).mkdir(parents=True,exist_ok=True)
    for p in sorted(root.rglob('*'),key=lambda p:len(p.parts),reverse=True):
        if p.is_dir():p.chmod(0o555)
    root.chmod(0o555);tree(root,rows,empty);return rows

def validate_roles(plan):
    if (type(plan) is not dict or plan.get('protocol')!='imortal-receiver-full-image-assembly-pending-v1'
            or any(plan.get(k) is not False for k in ('enabled','production_ready','live_signing_enabled','credential_enrollment_enabled'))
            or set(plan.get('required_component_candidates',{}))!=set(ROLES)):raise ValueError('DISABLED_EXACT_COMPONENT_PLAN_REQUIRED')
    for role,item in plan['required_component_candidates'].items():
        if type(item) is not dict or set(item)!={'artifact','sha256'} or not name(item['artifact']).startswith('artifacts/') or not HEX.fullmatch(item['sha256']):raise ValueError('PINNED_PUBLIC_ARTIFACT_REQUIRED')

def inventory(root,manifest):
    rows={}
    for n,row in manifest['files'].items():
        name(n);raw=pinned(root/n,row['sha256']);size=row.get('size',row.get('bytes'))
        if len(raw)!=size or row['mode'] not in (0o444,0o555):raise ValueError('INPUT_MANIFEST_MISMATCH')
        rows[n]=dict(sha256=row['sha256'],size=size,mode=row['mode'])
    declared=set(manifest.get('directories',{}))
    derived={p.as_posix() for n in rows for p in PurePosixPath(n).parents if str(p)!='.'}
    empty=declared-derived
    for n in empty:name(n)
    tree(root,rows,empty);return rows,empty

def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_BUILDER_REQUIRED')
    output=Path(output)
    if not output.is_absolute() or output.resolve()!=output or not output.is_relative_to(ROOT/'artifacts') or output.exists() or not output.parent.is_dir():raise ValueError('FRESH_WORKSPACE_OUTPUT_REQUIRED')
    documents={};entries={};empties=set();inputs={};images={}
    inputs[Path(__file__).resolve().relative_to(ROOT).as_posix()]=sha(read(Path(__file__).resolve()))
    def document(n):
        name(n);raw=read(ROOT/n,4*1024*1024);documents[n]=sha(raw);return json.loads(raw)
    plan=document(PLAN);validate_roles(plan)
    for role,item in plan['required_component_candidates'].items():add(entries,ROLES[role],ROOT/item['artifact'],item['sha256']);inputs[item['artifact']]=item['sha256']
    closure_name='artifacts/receiver-principal-binding-20261102/linux/review.json';closure=document(closure_name)
    if len(closure['files'])!=13 or closure['transformed_modules']!=11 or closure['production_ready'] is not False:raise ValueError('REVIEWED_TRANSFORMED_CLOSURE_REQUIRED')
    for n,h in closure['sources'].items():pinned(ROOT/n,h);inputs[n]=h
    for n,item in closure['files'].items():
        source=ROOT/'artifacts/receiver-principal-binding-20261102/linux/component'/name(n)
        if len(pinned(source,item['sha256']))!=item['size']:raise ValueError('CLOSURE_SIZE_MISMATCH')
        add(entries,'roots/node/opt/imortal-receiver/'+n,source,item['sha256']);inputs[source.relative_to(ROOT).as_posix()]=item['sha256']
    for n in plan['required_sources_of_closure']:
        report=document(n)
        for source,h in report.get('source_sha256',{}).items():
            if not source.startswith(('components/','tools/','scripts/','deployment/')):source='components/tee-secret-runtime/'+source
            # Operator test sources are pinned evidence only; never image entries.
            pinned(ROOT/source,h);inputs[source]=h
    with tempfile.TemporaryDirectory(prefix='imortal-receiver-roots-') as tmp:
        temp=Path(tmp);temp.chmod(0o700)
        for label,plan_name,image_field in [('python','deployment/production-completion/user-space-runtime.pending.json','image'),('node','deployment/production-completion/node-receiver-runtime.pending.json','candidate')]:
            old=document(plan_name)
            if any(old[k] is not False for k in ('enabled','production_ready','live_signing_enabled')):raise ValueError('UNAPPROVED_BASE_REQUIRED')
            manifest=document(old['manifest'])
            if documents[old['manifest']]!=old['manifest_sha256']:raise ValueError('BASE_MANIFEST_PIN_MISMATCH')
            raw=pinned(ROOT/old[image_field],old['image_sha256']);inputs[old[image_field]]=old['image_sha256']
            snapshot=temp/(label+'.squashfs');snapshot.write_bytes(raw);base=temp/(label+'-root')
            subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(base),str(snapshot)],check=True,capture_output=True,timeout=120)
            rows,empty=inventory(base,manifest);images[label]=rows
            for n,row in rows.items():add(entries,'roots/'+label+'/'+n,base/n,row['sha256'])
            empties.update('roots/'+label+'/'+n for n in empty)
        conflicts=sorted(n for n in set(images['python'])&set(images['node']) if images['python'][n]['sha256']!=images['node'][n]['sha256'])
        rows=stage(entries,temp/'assembled',empties);output.mkdir(mode=0o700)
        command=['/usr/bin/mksquashfs',str(temp/'assembled'),str(output/'receiver-roots.squashfs'),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress']
        subprocess.run(command,check=True,capture_output=True,timeout=300)
        second=temp/'second.squashfs';command[2]=str(second);subprocess.run(command,check=True,capture_output=True,timeout=300)
        image=read(output/'receiver-roots.squashfs');assert image==read(second)
        for index,snapshot in enumerate((output/'receiver-roots.squashfs',second)):
            unpacked=temp/('readback-'+str(index));subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(snapshot)],check=True,capture_output=True,timeout=120);tree(unpacked,rows,empties)
        for n,h in {**inputs,**documents}.items():pinned(ROOT/n,h)
        for p,h in entries.values():pinned(p,h)
        manifest=dict(protocol='imortal-receiver-multi-root-candidate-v1',files=rows,empty_directories=sorted(empties),required_roles={k:dict(path=v,sha256=rows[v]['sha256']) for k,v in ROLES.items()},input_sha256={**inputs,**documents},preserved_incompatible_library_paths=conflicts,separate_roots_are_kernel_isolation=False,native_archive_is_executable=False,production_entrypoint=None,complete_runtime_accepted=False,full_identifier_obfuscation=False,release_approved=False,production_ready=False,live_signing_enabled=False)
        (output/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
        result=dict(scope='unsigned-multi-root-candidate-exact-readback-only',files_verified=len(rows),required_artifact_roles_verified=len(ROLES),conflicting_library_paths_preserved=len(conflicts),two_builds_identical=True,two_readbacks_verified=True,image_sha256=sha(image),manifest_sha256=sha(read(output/'manifest.json')),input_binaries_executed=False,production_host_linked=False,os_kernel_packaged=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(result,indent=2)+'\n');return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();print(json.dumps(build(args.output)))
