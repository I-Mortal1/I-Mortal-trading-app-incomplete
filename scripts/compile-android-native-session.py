#!/usr/bin/env python3
"""Offline source check using cached Kotlin and Android jars; no daemon or APK."""
# I_Mortal: direct compiler entry needs its own independently reviewed diagnostic.
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse
from pathlib import Path
import hashlib
import json
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--gradle-cache',type=Path,required=True)
p.add_argument('--sdk',type=Path,required=True)
p.add_argument('--include-web-host',action='store_true',help='Also compile the native WebView bridge against cached AndroidX WebKit.')
p.add_argument('--api-level',choices=('35','36'),default='35')
p.add_argument('--gradle-version',choices=('8.9','8.11.1'),default='8.9')
a=p.parse_args();cache=a.gradle_cache/'caches/modules-2/files-2.1'
def jar(group,name,version):
    files=list((cache/group/name/version).glob('*/*.jar'))
    if len(files)!=1:raise SystemExit('Required cached compiler dependency missing; no download attempted.')
    return str(files[0])
stdlib=jar('org.jetbrains.kotlin','kotlin-stdlib','2.0.21')
compiler=':'.join([jar('org.jetbrains.kotlin','kotlin-compiler-embeddable','2.0.21'),stdlib,
    jar('org.jetbrains.kotlin','kotlin-script-runtime','2.0.21'),jar('org.jetbrains.kotlin','kotlin-reflect','1.6.10'),
    jar('org.jetbrains.intellij.deps','trove4j','1.0.20200330'),jar('org.jetbrains.kotlinx','kotlinx-coroutines-core-jvm','1.6.4'),
    jar('org.jetbrains','annotations','13.0')])
android=a.sdk/('platforms/android-'+a.api_level+'/android.jar')
if not android.is_file():raise SystemExit('Cached Android '+a.api_level+' API jar required.')
aars=sorted((a.gradle_cache/('caches/'+a.gradle_version+'/transforms')).glob('*/transformed/*/jars/classes.jar'))
if not aars:raise SystemExit('Cached Android library jars required.')
classpath=':'.join([str(android),stdlib,jar('org.jetbrains','annotations','13.0'),
    jar('androidx.annotation','annotation-jvm','1.8.1'),*map(str,aars)])
root=Path(__file__).resolve().parents[1]
names=['NativeStoreTransactionGuard','SessionProtection','SessionRecordEnvelope','NativePendingRecordEnvelope','NativeSessionStoreProfile',
       'NativeSessionActivation','NativeSessionReplacementEvidence','DurableNativeSessionStore','NativeSessionRecipient','RecipientProofState','NativeSessionEnvelope','RegistrationDeviceKey']
sources=sorted((root/'components/android/src/main/kotlin/com/imortal/auth').glob('*.kt'))
if a.include_web_host:
    sources.append(root/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt')
    sources.append(root/'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeSigningRoutePolicy.kt')
with tempfile.TemporaryDirectory(prefix='imortal-android-session-compile-') as work:
    result=subprocess.run(['java','-cp',compiler,'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-jvm-target','17',
        '-no-stdlib','-no-reflect','-classpath',classpath,'-d',work,*map(str,sources)],check=False,timeout=120)
    if result.returncode:raise SystemExit("Android Kotlin source compilation failed; no runtime verification performed.")
    print(json.dumps({'scope':'offline-android-kotlin-source-compile-only','sources_compiled':len(sources),
        'gradle_build_verified':False,'physical_device_tested':False,'registration_activated':False,
        'source_sha256':{str(path.relative_to(root)):hashlib.sha256(path.read_bytes()).hexdigest() for path in sources}},indent=2))
