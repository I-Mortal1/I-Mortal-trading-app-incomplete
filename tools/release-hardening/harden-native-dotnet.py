#!/usr/bin/env python3
"""Create a NEW obfuscated native-library candidate; never signs or deploys it."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET
import importlib.util
import os
import stat
import re

_material_spec=importlib.util.spec_from_file_location('dotnet_release_material',Path(__file__).with_name('private_material.py'))
_material=importlib.util.module_from_spec(_material_spec);_material_spec.loader.exec_module(_material)

MODULES=['IMortal.DeviceKeys','IMortal.NativeDeviceSession','IMortal.NativeSessionStorage']
TEST='IMortal.NativeSessionStorage.Tests'
AUTH_MODULES=MODULES+['IMortal.AccountAuthentication','IMortal.NativeDeviceSession.Server','IMortal.AccountAuthentication.Host']
HOST_MODULES=['IMortal.AccountAuthentication','IMortal.NativeDeviceSession','IMortal.NativeDeviceSession.Server','IMortal.AccountAuthentication.Host']
AUTH_TESTS=[TEST,'IMortal.AccountAuthentication.Tests','IMortal.NativeDeviceSession.Tests']
CORE_MODULES=['I-Mortal.TrustBroker']
DESKTOP_MODULES=['IMortal.DeviceKeys','IMortal.NativeDeviceSession','IMortal.WindowsDeviceHost']

def module_bytes(path):
    """Bounded regular-file snapshot; no link or special-file acceptance."""
    before=path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1
            or getattr(before,'st_file_attributes',0)&0x400
            or not 0<before.st_size<=256*1024*1024):
        raise SystemExit('Unsafe transformed module; candidate unapproved.')
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
    fd=os.open(path,flags)
    try:
        opened=os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1
                or (before.st_dev,before.st_ino,before.st_size)!=(opened.st_dev,opened.st_ino,opened.st_size)):
            raise SystemExit('Changed transformed module; candidate unapproved.')
        with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read(before.st_size+1)
        after=os.fstat(fd);named=path.lstat()
        fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
        if (fields(opened)!=fields(after) or len(raw)!=opened.st_size
                or not stat.S_ISREG(named.st_mode) or getattr(named,'st_file_attributes',0)&0x400
                or (named.st_dev,named.st_ino,named.st_size,named.st_nlink)!=(after.st_dev,after.st_ino,after.st_size,1)):
            raise SystemExit('Changed transformed module; candidate unapproved.')
        return raw
    finally:os.close(fd)

def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--private-work',type=Path,required=True)
    p.add_argument('--tool',type=Path,required=True)
    p.add_argument('--tool-sha256',required=True)
    p.add_argument('--framework',type=Path,required=True)
    p.add_argument('--additional-framework',type=Path,action='append',default=[])
    p.add_argument('--include-synthetic-tests',action='store_true')
    p.add_argument('--profile',choices=['native','authentication','authentication-host','core','desktop'],default='native')
    a=p.parse_args()
    for path in (a.source,a.output,a.private_work,a.tool,a.framework,*a.additional_framework):
        if not path.is_absolute() or path.resolve()!=path:raise SystemExit('Absolute unlinked paths required.')
    if a.output.exists() or a.private_work.exists():raise SystemExit('Fresh output and private-work directories required.')
    for output in (a.output,a.private_work):
        if output==a.source or a.source in output.parents or output in a.source.parents:raise SystemExit('Source/output overlap denied.')
    if a.output==a.private_work or a.output in a.private_work.parents or a.private_work in a.output.parents:raise SystemExit('Private maps must be outside candidate.')
    if a.profile in ('core','desktop','authentication-host') and a.include_synthetic_tests:raise SystemExit('This profile requires separate transformed application acceptance; synthetic native harness is not interchangeable.')
    selected=DESKTOP_MODULES if a.profile=='desktop' else CORE_MODULES if a.profile=='core' else AUTH_MODULES if a.profile=='authentication' else HOST_MODULES if a.profile=='authentication-host' else MODULES
    tests=AUTH_TESTS if a.profile=='authentication' else [TEST]
    modules=selected+(tests if a.include_synthetic_tests else [])
    for name in modules:
        if not (a.source/(name+'.dll')).is_file():raise SystemExit('Required native module missing.')
    if not re.fullmatch('[0-9a-f]{64}',a.tool_sha256):raise SystemExit('Explicit canonical tool SHA-256 pin required.')
    def verify_tool():
        if hashlib.sha256(module_bytes(a.tool)).hexdigest()!=a.tool_sha256:
            raise SystemExit('Transformer executable pin mismatch; candidate unapproved.')
    verify_tool()
    version=subprocess.run([str(a.tool),'--version'],check=True,capture_output=True,text=True,timeout=15)
    verify_tool()
    if '2.2.50' not in version.stdout+version.stderr:raise SystemExit('Pinned Obfuscar 2.2.50 required.')
    inputs={};input_modes={};total=0
    for count,path in enumerate(a.source.rglob('*'),1):
        if count>10000:raise SystemExit('Build input tree limit exceeded.')
        if (path.is_symlink() or getattr(path.lstat(),'st_file_attributes',0)&0x400
                or (not path.is_file() and not path.is_dir())):raise SystemExit('Linked/special build input denied.')
        if not path.is_file():continue
        if path.suffix in ('.pdb','.xml'):continue
        fixture=path.name in {'native-session-activation.fixture.json','native-session-envelope.fixture.json'} and a.include_synthetic_tests
        sidecar=path.suffix=='.json' and (path.name.endswith('.deps.json') or path.name.endswith('.runtimeconfig.json'))
        binary=path.suffix in ('.dll','.so','.dylib','.exe')
        test_host=path.name in tests and a.include_synthetic_tests
        if not (fixture or sidecar or binary or test_host):
            raise SystemExit('Unexpected build input; keys, mappings and configuration are never copied.')
        raw=module_bytes(path);total+=len(raw)
        if total>512*1024*1024:raise SystemExit('Build input byte limit exceeded.')
        relative=path.relative_to(a.source).as_posix()
        inputs[relative]=raw;input_modes[relative]=stat.S_IMODE(path.stat().st_mode)&0o755
        if fixture or sidecar:_material.assert_public_content(path.name,raw)
    a.private_work.mkdir(mode=0o700)
    originals=a.private_work/'pre-transform-candidate';originals.mkdir(mode=0o700)
    for relative,raw in inputs.items():
        target=originals/relative;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with target.open('xb') as stream:stream.write(raw)
    original_hashes={name+'.dll':hashlib.sha256(inputs[name+'.dll']).hexdigest() for name in modules}
    transformed=a.private_work/'transformed';transformed.mkdir(mode=0o700)
    config=ET.Element('Obfuscator')
    values={'InPath':str(originals),'OutPath':str(transformed),'KeepPublicApi':'true','HidePrivateApi':'true',
        'RenameProperties':'false','RenameEvents':'false','RenameFields':'false',
        'HideStrings':'false','UseUnicodeNames':'false'}
    for key,value in values.items():ET.SubElement(config,'Var',name=key,value=value)
    for framework in [a.framework,*a.additional_framework]:ET.SubElement(config,'AssemblySearchPath',path=str(framework))
    for name in modules:
        module=ET.SubElement(config,'Module',file=str(originals/(name+'.dll')))
        # 2.2.50 removes constructor parameter metadata despite an unsupported
        # RenameParameters variable. JSON positional DTOs require those names.
        ET.SubElement(module,'SkipMethod',type='*',name='.ctor')
        # ASP.NET binds lambda parameter names through reflection. Keep entry
        # point/handler metadata, while other private types/methods can rename.
        ET.SubElement(module,'SkipMethod',type='Program*',name='*')
        # These minimal-API delegates live outside top-level Program. ASP.NET
        # infers their route/service parameters by name during endpoint creation.
        # Renaming their metadata breaks the whole endpoint data source, even
        # unrelated public policy routes. Keep only this handler family stable.
        ET.SubElement(module,'SkipMethod',type='ScalingApprovalEndpoints*',name='*')
    config_path=a.private_work/'obfuscar.xml';ET.ElementTree(config).write(config_path,encoding='utf-8',xml_declaration=True)
    verify_tool()
    subprocess.run([str(a.tool),str(config_path)],check=True,timeout=180)
    verify_tool()
    retained=set()
    for count,path in enumerate(originals.rglob('*'),1):
        if count>10000 or path.is_symlink() or getattr(path.lstat(),'st_file_attributes',0)&0x400:
            raise SystemExit('Transformation input changed; candidate unapproved.')
        if path.is_dir():continue
        relative=path.relative_to(originals).as_posix();retained.add(relative)
        if relative not in inputs or module_bytes(path)!=inputs[relative]:
            raise SystemExit('Transformation input changed; candidate unapproved.')
    if retained!=set(inputs):raise SystemExit('Transformation input changed; candidate unapproved.')
    for name in modules:
        source=a.source/(name+'.dll')
        if (source.is_symlink() or not source.is_file()
                or hashlib.sha256(source.read_bytes()).hexdigest()!=original_hashes[source.name]
                or hashlib.sha256((originals/source.name).read_bytes()).hexdigest()!=original_hashes[source.name]):
            raise SystemExit('Transformation input changed; candidate unapproved.')
    captured={name+'.dll':module_bytes(transformed/(name+'.dll')) for name in modules}
    # Runtime dependency copies are needed only for the software acceptance suite.
    if a.include_synthetic_tests:
        a.output.mkdir(mode=0o700)
        for relative,raw in inputs.items():
            target=a.output/relative;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with target.open('xb') as stream:stream.write(raw)
            target.chmod(input_modes[relative])
    else:
        a.output.mkdir(mode=0o700)
    hashes={}
    for name in modules:
        source=a.source/(name+'.dll');result=transformed/(name+'.dll')
        target=a.output/result.name
        if target.is_symlink() or (target.exists() and target.stat().st_nlink!=1):
            raise SystemExit('Unsafe candidate module; candidate unapproved.')
        target.write_bytes(captured[result.name])
        hashes[result.name]={'source':original_hashes[source.name],'candidate':hashlib.sha256(captured[result.name]).hexdigest()}
    report={'scope':'unsigned-native-obfuscation-candidate-only','tool':'Obfuscar 2.2.50',
        'profile':a.profile,'contains_synthetic_test_assembly':a.include_synthetic_tests,'private_maps_in_candidate':False,
        'public_api_properties_fields_and_protocol_strings_preserved':True,
        'constructor_and_endpoint_parameter_metadata_preserved':True,
        'endpoint_metadata_preserved_types':['Program*','ScalingApprovalEndpoints*'],
        'all_authentication_surfaces_covered':False,
        'coverage_limitations':(['HTTP authentication host not transformed by this profile'] if a.profile not in ('authentication','authentication-host') else [])+['Python compilation is not full identifier obfuscation',
            'Apple full identifier obfuscation and final Xcode archive not verified','Hardware paths not accepted'],'transformed_runtime_tests_passed':False,
        'hardware_attestation_verified':False,'release_approved':False,'production_ready':False,'live_signing_enabled':False,'modules':hashes,
        'captured_build_input_sha256':{name:hashlib.sha256(raw).hexdigest() for name,raw in inputs.items()}}
    report['transformer_uses_retained_input_paths']=True
    report['transformer_executable_sha256']=a.tool_sha256
    if a.include_synthetic_tests:
        for name,raw in inputs.items():
            if name in hashes:continue
            if hashlib.sha256(module_bytes(a.output/name)).hexdigest()!=hashlib.sha256(raw).hexdigest():
                raise SystemExit('Candidate dependency changed; candidate unapproved.')
    for name,pair in hashes.items():
        if hashlib.sha256(module_bytes(a.output/name)).hexdigest()!=pair['candidate']:
            raise SystemExit('Candidate bytes changed; candidate unapproved.')
    expected=set(inputs) if a.include_synthetic_tests else set(hashes)
    observed=set()
    for count,path in enumerate(a.output.rglob('*'),1):
        if (count>10000 or path.is_symlink()
                or getattr(path.lstat(),'st_file_attributes',0)&0x400):
            raise SystemExit('Candidate inventory changed; candidate unapproved.')
        if path.is_dir():continue
        relative=path.relative_to(a.output).as_posix()
        if relative not in expected:
            raise SystemExit('Candidate inventory changed; candidate unapproved.')
        observed.add(relative)
    if observed!=expected:raise SystemExit('Candidate inventory changed; candidate unapproved.')
    (a.output/'native-obfuscation-inventory.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'candidate_created':True,'release_approved':False,'live_signing_enabled':False}))

if __name__=='__main__':main()
