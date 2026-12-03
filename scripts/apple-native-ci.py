#!/usr/bin/env python3
"""Hosted Mac software checks only. No credentials, signing or deployment."""
# I_Mortal: deny before imports or toolchain/path initialization.
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse
import hashlib
import os
import json
import platform
import plistlib
from pathlib import Path
import re
import subprocess
import tempfile
import shutil

ROOT=Path(__file__).resolve().parents[1]
DIAGNOSTIC_INPUTS=('Info.plist','IMortalDeviceTestApp.swift','IMortalDeviceTest.xcodeproj/project.pbxproj',
    'Release.xcconfig','check-preparation.py','ci_scripts/ci_post_clone.sh',
    'IMortalDeviceTest.xcodeproj/xcshareddata/xcschemes/IMortalDeviceTest.xcscheme')
def simulator_id(value):
    options=[]
    for runtime,devices in value.get('devices',{}).items():
        if '.iOS-' not in runtime:continue
        for device in devices:
            identifier=device.get('udid','')
            if (device.get('isAvailable') is True and device.get('name','').startswith('iPhone')
                    and re.fullmatch(r'[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}',identifier)):
                options.append((runtime,device['name'],identifier))
    if not options:raise ValueError('No available iPhone simulator; no physical-device fallback.')
    return sorted(options)[-1][2]

def package_scheme(value):
    names=[]
    for section in ('workspace','project'):
        names.extend(value.get(section,{}).get('schemes',[]))
    for expected in ('IMortalBiometricLogin-Package','IMortalBiometricLogin'):
        if expected in names:return expected
    raise ValueError('Expected package test scheme missing; no application-signing fallback.')

def source_inventory(root):
    package=root/'components/apple'
    for directory in (package/'BrandAssets.xcassets',root/'components/browser-extension'):
        if directory.is_symlink() or not directory.is_dir():raise ValueError('Branded companion source directory required.')
    files=[package/'Package.swift',package/'ReleaseHardening.xcconfig',package/'BrandAssets.provenance.json',
           package/'SafariCompanion/SafariWebExtensionHandler.swift',
           root/'scripts/apple-native-ci.py',root/'scripts/build-safari-extension.py',root/'scripts/test-safari-companion.py',
           root/'tools/release-hardening/png_structure.py',root/'.github/workflows/apple-native-checks.yml']
    files.extend(package/'DeviceTestApp'/name for name in DIAGNOSTIC_INPUTS)
    for name in ('Sources','Tests'):
        files.extend(sorted((package/name).rglob('*')))
    files.extend(sorted((package/'BrandAssets.xcassets').rglob('*')))
    files.extend(sorted((root/'components/browser-extension').rglob('*')))
    inventory={}
    for file in files:
        if file.is_symlink():raise ValueError('Linked source rejected.')
        if file.is_dir():continue
        if not file.is_file() or file.stat().st_size>1024*1024:raise ValueError('Unexpected source file.')
        relative=file.relative_to(root).as_posix()
        if file.suffix not in ('.swift','.h','.modulemap','.json','.py','.xcconfig','.plist','.pbxproj','.yml','.sh','.xcscheme','.png','.html','.css','.md'):raise ValueError('Unexpected source extension.')
        inventory[relative]=hashlib.sha256(file.read_bytes()).hexdigest()
    if not 3<=len(inventory)<=300:raise ValueError('Unexpected source inventory.')
    return dict(sorted(inventory.items()))

def verify_source_manifest(path,inventory):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>1024*1024:
        raise ValueError('APPLE_SOURCE_MANIFEST_REQUIRED')
    def unique(pairs):
        result={}
        for name,value in pairs:
            if name in result:raise ValueError('APPLE_SOURCE_MANIFEST_DUPLICATE_FIELD')
            result[name]=value
        return result
    raw=path.read_bytes();value=json.loads(raw,object_pairs_hook=unique)
    fixed={'scope':'private-apple-native-software-source-handoff-only',
        'contains_only_public_synthetic_test_key_material':True,'uploaded':False,
        'apple_build_verified':False,'hardware_verified':False,'registration_activated':False,'production_ready':False}
    if not isinstance(value,dict) or set(value)!=set(fixed)|{'source_sha256'} or any(type(value.get(k)) is not type(v) or value.get(k)!=v for k,v in fixed.items()):
        raise ValueError('APPLE_SOURCE_MANIFEST_INVALID')
    expected=value['source_sha256']
    if not isinstance(expected,dict) or not 3<=len(expected)<=300 or any(not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v) for v in expected.values()) or expected!=inventory:
        raise ValueError('APPLE_SOURCE_MANIFEST_MISMATCH')
    return hashlib.sha256(raw).hexdigest()

def write_report(path,report):
    if path is None:return
    path=Path(path)
    if path.parent.resolve()!=path.parent.absolute():raise ValueError('Report parent must be canonical.')
    if path.exists() or path.is_symlink():raise FileExistsError('Report exists; no replacement allowed.')
    payload=(json.dumps(report,indent=2,allow_nan=False)+'\n').encode('utf-8')
    descriptor,temporary=tempfile.mkstemp(prefix='.imortal-apple-report-',suffix='.partial',dir=path.parent)
    temporary=Path(temporary)
    try:
        with os.fdopen(descriptor,'wb') as output:
            output.write(payload);output.flush();os.fsync(output.fileno())
        if temporary.read_bytes()!=payload:raise ValueError('Report readback mismatch.')
        os.link(temporary,path,follow_symlinks=False)
    finally:
        temporary.unlink(missing_ok=True)

def validate_diagnostic_configuration(package):
    path=package/'DeviceTestApp/Info.plist'
    if path.is_symlink() or not path.is_file() or path.stat().st_size>65536:
        raise ValueError('APPLE_DIAGNOSTIC_CONFIGURATION_REQUIRED')
    info=plistlib.loads(path.read_bytes())
    if not isinstance(info,dict):raise ValueError('APPLE_DIAGNOSTIC_CONFIGURATION_REQUIRED')
    description=info.get('NSFaceIDUsageDescription')
    if not isinstance(description,str) or not description.strip():
        raise ValueError('APPLE_FACE_ID_USAGE_DESCRIPTION_REQUIRED')
    if 'NSAppTransportSecurity' in info:
        raise ValueError('APPLE_TRANSPORT_EXCEPTION_NOT_ALLOWED')

DIAGNOSTIC_RELEASE_SETTINGS={
    'SWIFT_OPTIMIZATION_LEVEL':'-O','SWIFT_COMPILATION_MODE':'wholemodule',
    'DEBUG_INFORMATION_FORMAT':'dwarf-with-dsym','STRIP_INSTALLED_PRODUCT':'YES',
    'STRIP_STYLE':'non-global','STRIP_SWIFT_SYMBOLS':'YES','COPY_PHASE_STRIP':'YES',
    'ENABLE_TESTABILITY':'NO','GCC_SYMBOLS_PRIVATE_EXTERN':'YES','DEAD_CODE_STRIPPING':'YES',
    'CODE_SIGNING_ALLOWED':'NO','CODE_SIGNING_REQUIRED':'NO','CODE_SIGN_IDENTITY':''}

def verify_diagnostic_release_settings(value):
    if not isinstance(value,list):raise ValueError('APPLE_RELEASE_SETTINGS_REQUIRED')
    targets=[entry for entry in value if isinstance(entry,dict) and entry.get('target')=='IMortalDeviceTest']
    if len(targets)!=1:raise ValueError('APPLE_RELEASE_SETTINGS_REQUIRED')
    settings=targets[0].get('buildSettings')
    # Xcode omits an empty CODE_SIGN_IDENTITY from JSON. Only that missing
    # field is equivalent to an empty identity; explicit null/nonempty values
    # and missing/changed signing controls still deny the diagnostic build.
    if not isinstance(settings,dict) or any(settings.get(k, '' if k=='CODE_SIGN_IDENTITY' else None)!=v for k,v in DIAGNOSTIC_RELEASE_SETTINGS.items()):
        raise ValueError('APPLE_RELEASE_SETTINGS_MISMATCH')

def run_checks(phase):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if platform.system()!='Darwin':raise RuntimeError('APPLE_SDK_REQUIRED')
    package=ROOT/'components/apple'
    if phase in ('ios','all','diagnostic'):validate_diagnostic_configuration(package)
    subprocess.run(['xcodebuild','-version'],check=True,timeout=30)
    subprocess.run(['swift','--version'],check=True,timeout=30)
    if phase in ('macos','all'):
        subprocess.run(['swift','test','--package-path',str(package)],check=True,timeout=600)
        subprocess.run(['swift','build','--package-path',str(package),'-c','release'],check=True,timeout=300)
    if phase in ('ios','all'):
        listed=subprocess.run(['xcrun','simctl','list','devices','available','--json'],check=True,capture_output=True,text=True,timeout=30)
        target=simulator_id(json.loads(listed.stdout))
        schemes=subprocess.run(['xcodebuild','-list','-json'],cwd=package,check=True,capture_output=True,text=True,timeout=60)
        scheme=package_scheme(json.loads(schemes.stdout))
        with tempfile.TemporaryDirectory(prefix='imortal-ios-simulator-check-') as output:
            subprocess.run(['xcodebuild','-scheme',scheme,'-sdk','iphonesimulator',
                '-destination','platform=iOS Simulator,id='+target,'-derivedDataPath',output,
                'CODE_SIGNING_ALLOWED=NO','test'],cwd=package,check=True,timeout=900)

    if phase in ('ios','all','diagnostic'):
        # Build the capability diagnostic too, in a private copy so Xcode's
        # generated project state cannot modify the reviewed source inputs.
        with tempfile.TemporaryDirectory(prefix='imortal-ios-diagnostic-check-') as output:
            stage=Path(output)/'DeviceTestApp';stage.mkdir()
            for name in DIAGNOSTIC_INPUTS:
                original=package/'DeviceTestApp'/name;target=stage/name
                target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(original,target)
            config=stage.parent/'ReleaseHardening.xcconfig'
            shutil.copyfile(package/'ReleaseHardening.xcconfig',config)
            shutil.copytree(package/'BrandAssets.xcassets',stage.parent/'BrandAssets.xcassets')
            command=['xcodebuild','-project',str(stage/'IMortalDeviceTest.xcodeproj'),
                '-target','IMortalDeviceTest','-configuration','Release','-sdk','iphonesimulator',
                '-xcconfig',str(config),'CODE_SIGNING_ALLOWED=NO','CODE_SIGNING_REQUIRED=NO','CODE_SIGN_IDENTITY=']
            effective=subprocess.run(command+['-showBuildSettings','-json'],cwd=stage,check=True,
                capture_output=True,text=True,timeout=60)
            if len(effective.stdout)>1024*1024:raise ValueError('APPLE_RELEASE_SETTINGS_TOO_LARGE')
            verify_diagnostic_release_settings(json.loads(effective.stdout))
            subprocess.run(command+['build'],cwd=stage,check=True,timeout=300)
    return {'unsigned_diagnostic_release_settings_verified':phase in ('ios','all','diagnostic')}

def main(argv=None):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=['macos','ios','all','diagnostic'],default='all')
    parser.add_argument('--report',type=Path,help='Create a new local JSON report; existing files are never replaced.')
    parser.add_argument('--expected-manifest',type=Path,help='Verify the private source handoff inventory before compilation; auto-detected in extracted packages.')
    args=parser.parse_args(argv)
    # Reject existing output before any compiler work; no test is repeated because
    # the operator accidentally chose an existing report file.
    if args.report is not None:
        if args.report.exists() or args.report.is_symlink():
            raise SystemExit('Report destination exists; no tests started.')
        if not args.report.parent.is_dir() or args.report.parent.resolve()!=args.report.parent.absolute():
            raise SystemExit('Report parent must be an existing canonical directory; no tests started.')
    report={'scope':'apple-hosted-software-checks-only','phase':args.phase,'host_platform':platform.system(),
        'status':'failed','requested_software_checks_passed':False,'expected_source_manifest_verified':False,'physical_device_tested':False,
        'secure_enclave_or_biometrics_verified':False,'hardware_attestation_verified':False,
        'unsigned_diagnostic_release_settings_verified':False,'final_application_archive_tested':False,'testflight_uploaded':False,'signing_performed':False,'registration_activated':False,'production_ready':False}
    result=1
    try:
        report['source_sha256']=source_inventory(ROOT)
        manifest=args.expected_manifest
        default_manifest=ROOT/'apple-native-source-manifest.json'
        if manifest is None and (default_manifest.exists() or default_manifest.is_symlink()):manifest=default_manifest
        manifest_hash=verify_source_manifest(manifest,report['source_sha256']) if manifest is not None else None
        if manifest_hash is not None:report.update(expected_source_manifest_verified=True,expected_source_manifest_sha256=manifest_hash)
        if platform.system()!='Darwin':
            report.update(status='blocked',failure_code='APPLE_SDK_REQUIRED');result=2
        else:
            checked=run_checks(args.phase)
            if source_inventory(ROOT)!=report['source_sha256']:raise ValueError('Source changed during checks.')
            if manifest is not None and verify_source_manifest(manifest,report['source_sha256'])!=manifest_hash:raise ValueError('Source manifest changed during checks.')
            report.update(status='passed',requested_software_checks_passed=True)
            report['unsigned_diagnostic_release_settings_verified']=isinstance(checked,dict) and checked.get('unsigned_diagnostic_release_settings_verified') is True
            result=0
    except Exception:
        report['expected_source_manifest_verified']=False
        report['failure_code']='SOFTWARE_CHECK_FAILED_OR_SOURCE_CHANGED'
    write_report(args.report,report)
    print(json.dumps(report))
    return result

if __name__=='__main__':raise SystemExit(main())
