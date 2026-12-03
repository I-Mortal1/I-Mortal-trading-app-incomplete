#!/usr/bin/env python3
"""Pinned developer SDK installation. Requires operator-approved SDK license.

No production credentials, app keys, device operations or cloud changes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile

URL='https://dl.google.com/android/repository/commandlinetools-linux-15859902_latest.zip'
SHA256='4e4c464f145a7512b57d088ac6c278c03c9eea610886b35a5e0804e74eedf583'

def install(root,accept):
    # SDK license consent does not establish toolchain or runtime admission.
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    root=root.expanduser().resolve()
    manager=root/'cmdline-tools/15859902/bin/sdkmanager'
    if not manager.is_file():
        root.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='imortal-android-sdk-') as temporary:
            archive=Path(temporary)/'tools.zip'
            with urllib.request.urlopen(URL,timeout=60) as response, archive.open('wb') as output:
                shutil.copyfileobj(response,output)
            if hashlib.sha256(archive.read_bytes()).hexdigest()!=SHA256:
                raise SystemExit('ANDROID_TOOL_ARCHIVE_CHECKSUM_MISMATCH; no tools executed')
            stage=Path(temporary)/'extracted'
            with zipfile.ZipFile(archive) as package:
                for member in package.infolist():
                    p=PurePosixPath(member.filename)
                    if p.is_absolute() or '..' in p.parts or not p.parts or p.parts[0]!='cmdline-tools':
                        raise SystemExit('UNEXPECTED_ANDROID_ARCHIVE_PATH')
                    if (member.external_attr>>16)&0o170000==0o120000:
                        raise SystemExit('UNEXPECTED_ANDROID_ARCHIVE_SYMLINK')
                package.extractall(stage)
            destination=manager.parents[1]
            if destination.exists():raise SystemExit('SDK_DESTINATION_EXISTS; inspect before changing')
            destination.parent.mkdir(parents=True,exist_ok=True)
            shutil.copytree(stage/'cmdline-tools',destination)
            for p in (destination/'bin').iterdir():
                if p.is_file():p.chmod(0o755)
    if not accept:
        print(json.dumps({'sdk_tools_prepared':True,'licenses_accepted':False,'sdk_packages_installed':False}))
        return
    # This switch must only be supplied after the operator accepts Google's terms.
    env={**os.environ,'ANDROID_HOME':str(root),'ANDROID_SDK_ROOT':str(root)}
    subprocess.run([str(manager),'--sdk_root='+str(root),'platform-tools','platforms;android-35','build-tools;34.0.0'],input='y\n'*20,text=True,env=env,check=True,timeout=900)
    for relative in ('build-tools/34.0.0/source.properties','build-tools/34.0.0/aapt2','platforms/android-35/android.jar','platform-tools/adb'):
        if not (root/relative).is_file():raise SystemExit('ANDROID_SDK_PACKAGE_INCOMPLETE; repair with SDK Manager')
    print(json.dumps({'sdk_tools_prepared':True,'licenses_accepted':True,'sdk_packages_installed':True,'sdk_root':str(root),'devices_modified':False}))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path.home()/'.local/share/imortal-android-sdk')
    p.add_argument('--accept-approved-license',action='store_true')
    args=p.parse_args();install(args.root,args.accept_approved_license)
