#!/usr/bin/env python3
"""Inspect Windows USB ADB or explicitly install only the I-Mortal diagnostic.

No personal data queries, credentials, device IDs in output or production apps.
"""
from pathlib import Path
import argparse,hashlib,json,subprocess,re
ROOT=Path(__file__).resolve().parents[1]
ADB=ROOT/'.local/android-windows-tools/platform-tools/adb.exe'
APK=ROOT/'artifacts/mobile-preparation-2026-10-18/I-Mortal-device-test-compatible-debug.apk'
SHA256='2df7fb3e007f4c8cfd837bb50f844a385aa9315e41fe57507d4b7319bd799a9c'
PACKAGE='com.imortal.devicetest'

def call(args,timeout=30):
    return subprocess.run([str(ADB),'-P','5038',*args],capture_output=True,text=True,timeout=timeout)

def main(install,copy_apk=False):
    if not ADB.is_file():return {'status':'WINDOWS_ADB_TOOLS_REQUIRED'}
    result=call(['devices']);devices=[]
    if result.returncode:return {'status':'ADB_UNAVAILABLE'}
    for line in result.stdout.splitlines():
        parts=line.split()
        if len(parts)>=2 and not line.startswith('List of devices'):devices.append((parts[0],parts[1]))
    if len(devices)!=1:return {'status':'NO_ADB_DEVICE' if not devices else 'MULTIPLE_DEVICES_STOPPED','device_count':len(devices)}
    serial,state=devices[0]
    if state!='device':return {'status':'PHONE_AUTHORIZATION_REQUIRED' if state=='unauthorized' else 'ADB_DEVICE_NOT_READY'}
    sdk=call(['-s',serial,'shell','getprop','ro.build.version.sdk'])
    if sdk.returncode or not sdk.stdout.strip().isdigit():return {'status':'ANDROID_VERSION_UNVERIFIED'}
    api=int(sdk.stdout.strip())
    if api<23:return {'status':'ANDROID_6_OR_NEWER_REQUIRED','android_api':api}
    if not install and not copy_apk:return {'status':'READY_FOR_DIAGNOSTIC_INSTALL','android_api':api,'devices_modified':False}
    if not APK.is_file() or hashlib.sha256(APK.read_bytes()).hexdigest()!=SHA256:
        return {'status':'EXPECTED_APK_CHECKSUM_REQUIRED','devices_modified':False}
    path='C:\\'+str(APK.relative_to('/mnt/c')).replace('/','\\')
    if copy_apk:
        destination='/sdcard/Download/I-Mortal-device-test-compatible-v2.apk'
        exists=call(['-s',serial,'shell','test','-e',destination])
        if exists.returncode==0:return {'status':'DIAGNOSTIC_APK_ALREADY_IN_DOWNLOADS','phone_file':'Download/I-Mortal-device-test-compatible-v2.apk'}
        copied=call(['-s',serial,'push',path,destination],timeout=120)
        if copied.returncode:return {'status':'DIAGNOSTIC_APK_COPY_FAILED'}
        verified=call(['-s',serial,'shell','sha256sum',destination])
        if verified.returncode or verified.stdout.split()[0]!=SHA256:return {'status':'COPIED_APK_CHECKSUM_UNVERIFIED'}
        return {'status':'DIAGNOSTIC_APK_COPIED_AND_VERIFIED','phone_file':'Download/I-Mortal-device-test-compatible-v2.apk','installation_requires_phone_approval':True,'production_registration_activated':False}
    installed=call(['-s',serial,'install','-r',path],timeout=120)
    if installed.returncode or 'Success' not in installed.stdout:
        match=re.search(r'Failure \[([A-Z_]+)', installed.stdout+'\n'+installed.stderr)
        return {'status':'DIAGNOSTIC_INSTALL_FAILED_NO_UNINSTALL_ATTEMPTED','installer_code':match.group(1) if match else 'UNCLASSIFIED_INSTALL_ERROR'}
    launch=call(['-s',serial,'shell','am','start','-W','-n',PACKAGE+'/.DeviceTestActivity'])
    running=call(['-s',serial,'shell','pidof',PACKAGE])
    return {'status':'DIAGNOSTIC_INSTALLED','android_api':api,'launch_command_succeeded':launch.returncode==0,
        'process_running':running.returncode==0 and bool(running.stdout.strip()),'wallet_keys_created':False,
        'production_registration_activated':False,'personal_data_queried':False}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);actions=parser.add_mutually_exclusive_group();actions.add_argument('--install',action='store_true');actions.add_argument('--copy-apk',action='store_true')
    args=parser.parse_args()
    try:report=main(args.install,args.copy_apk)
    except Exception:report={'status':'DIAGNOSTIC_TRANSPORT_FAILED','identifiers_and_errors_omitted':True}
    print(json.dumps(report,indent=2))
