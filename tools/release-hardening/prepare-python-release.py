"""Prepare a fresh private server-runtime candidate from a pinned installed tree.

Never modifies the input, bundles system libraries, signs or approves a release.
"""
import argparse,hashlib,importlib.util,json,os,stat,subprocess
from pathlib import Path,PurePosixPath
spec=importlib.util.spec_from_file_location('runtime_public_material',Path(__file__).with_name('private_material.py'))
guard=importlib.util.module_from_spec(spec);spec.loader.exec_module(guard)
EXCLUDED={'test','tests','__pycache__','site-packages','ensurepip','venv','idlelib','tkinter','turtledemo'}
def selected(name):
    p=PurePosixPath(name)
    if p.is_absolute() or str(p)!=name or '..' in p.parts or '\\' in name:raise ValueError('canonical relative file required')
    if name in ('bin/python3.12','lib/libpython3.12.so.1.0','lib/libpython3.so'):return True
    if p.parts[:2]!=('lib','python3.12'):return False
    if any(n in EXCLUDED or n.startswith('config-') for n in p.parts[2:]):return False
    if p.name.startswith(('_test','xxlimited')):return False
    return p.suffix in ('.py','.so') or p.name=='LICENSE.txt'
def digest(raw):return hashlib.sha256(raw).hexdigest()
def regular(path):
    if path.resolve()!=path:raise ValueError('source links denied')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or not 0<=s.st_size<128*1024*1024:raise ValueError('bounded regular file required')
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(s.st_size+1)
        after=os.fstat(fd)
        if len(raw)!=s.st_size or (s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise ValueError('source drift')
        return raw
    finally:os.close(fd)
def prepare(source,inventory,output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    for path in (source,inventory,output):
        if not path.is_absolute() or path.resolve()!=path:raise ValueError('canonical paths required')
    if output.exists() or output.is_relative_to(source) or source.is_relative_to(output):raise ValueError('fresh separate output required')
    inventory_raw=regular(inventory);pins=json.loads(inventory_raw)
    if pins.get('scope')!='private-patched-Python-installed-tree-inventory' or pins.get('compiled_tests')!=188:raise ValueError('current software inventory required')
    actual={};links={}
    for p in source.rglob('*'):
        name=p.relative_to(source).as_posix()
        if p.is_symlink():links[name]=os.readlink(p)
        elif p.is_file():actual[name]=p
        elif not p.is_dir():raise ValueError('special source object')
    if set(actual)!=set(pins['files']) or links!=pins['symlinks']:raise ValueError('installed tree differs from inventory')
    for name,path in actual.items():
        if digest(regular(path))!=pins['files'][name]['sha256']:raise ValueError('installed file drift')
    output.mkdir(mode=0o700);candidate=output/'python';candidate.mkdir(mode=0o700)
    report=dict(scope='private-cleaned-patched-Python-release-candidate',accepted=False,source_inventory_sha256=digest(inventory_raw),omitted_files=[],files={},elf_files_stripped=0,source_preserved=True,third_party_stdlib_source_retained=True,full_identifier_obfuscation=False,dependency_closure_bundled=False,release_approved=False,production_ready=False,live_signing_enabled=False)
    try:
        for name,path in sorted(actual.items()):
            if not selected(name):report['omitted_files'].append(name);continue
            raw=regular(path)
            if digest(raw)!=pins['files'][name]['sha256']:raise ValueError('selected input changed')
            target=candidate/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw);target.chmod(0o755 if name=='bin/python3.12' else 0o644)
            if raw[:4]==b'\x7fELF':
                subprocess.run(['/usr/bin/strip','--strip-unneeded',str(target)],check=True,capture_output=True,timeout=15,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
                d=subprocess.run(['/usr/bin/readelf','-d',str(target)],check=True,capture_output=True,timeout=15).stdout
                if b'(RPATH)' in d or b'(RUNPATH)' in d:raise ValueError('runtime search path review required')
                report['elf_files_stripped']+=1
            raw=regular(target);guard.assert_public_content(name,raw)
            report['files'][name]=dict(sha256=digest(raw),bytes=len(raw),mode=stat.S_IMODE(target.stat().st_mode))
        for name,path in actual.items():
            if digest(regular(path))!=pins['files'][name]['sha256']:raise ValueError('input changed during preparation')
        report.update(accepted=True,file_count=len(report['files']),content_guard_passed=True,source_tree_rechecked=True)
    finally:(output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
    return report
if __name__=='__main__':
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','inventory','output'):p.add_argument('--'+name,type=Path,required=True)
    report=prepare(**vars(p.parse_args()))
    print(json.dumps({k:v for k,v in report.items() if k not in ('files','omitted_files')},indent=2))
