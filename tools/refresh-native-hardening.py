"""Fresh offline .NET/Android software candidates, never install/sign/activate."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

root=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--kind',choices=['managed','android'],required=True)
p.add_argument('--output',type=Path,required=True)
p.add_argument('--private-work',type=Path,required=True)
p.add_argument('--obfuscar',type=Path)
p.add_argument('--tool-sha256')
p.add_argument('--sdk',type=Path)
p.add_argument('--gradle-cache',type=Path)
p.add_argument('--webroot',type=Path)
a=p.parse_args();output=a.output.absolute();work=a.private_work.absolute()
if a.kind=='managed' and (type(a.tool_sha256) is not str or not re.fullmatch('[0-9a-f]{64}',a.tool_sha256)):
    raise SystemExit('EXPLICIT_TRANSFORMER_PIN_REQUIRED')
if (output.exists() or work.exists() or output.parent.resolve()!=output.parent or work.parent.resolve()!=work.parent
        or not output.is_relative_to(root/'artifacts') or work.is_relative_to(root) or root.is_relative_to(work)):
    raise SystemExit('FRESH_CANONICAL_DISJOINT_PATHS_REQUIRED')
output.mkdir(mode=0o700);work.mkdir(mode=0o700)
env=dict(os.environ,DOTNET_ROLL_FORWARD='Major',DOTNET_CLI_TELEMETRY_OPTOUT='1',DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1',DOTNET_NOLOGO='1')
def run(command,log,*,cwd=root,timeout=180,extra=None):
    with (output/log).open('w') as stream:
        result=subprocess.run(list(map(str,command)),cwd=cwd,env={**env,**(extra or {})},stdout=stream,
            stderr=subprocess.STDOUT,timeout=timeout,umask=0o077)
    if result.returncode:raise RuntimeError('OFFLINE_NATIVE_STEP_FAILED: '+log)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def source_snapshot(folders):
    rows={}
    for name in folders:
        for path in (root/name).rglob('*'):
            rel=path.relative_to(root)
            if any(part in ('bin','obj','build','.gradle','__pycache__') and not (index==0 and part=='build')
                   for index,part in enumerate(rel.parts)):continue
            if path.suffix not in ('.cs','.csproj','.props','.targets','.kt','.kts','.pro','.xml','.properties','.json','.jar'):continue
            if not path.is_file() or path.resolve()!=path or path.stat().st_nlink!=1:raise RuntimeError('REGULAR_SOURCE_REQUIRED')
            rows[rel.as_posix()]=sha(path)
    return rows

report=dict(scope='offline-native-hardening-refresh',kind=a.kind,accepted=False,production_ready=False,
            live_signing_enabled=False,device_acceptance=False,all_platform_obfuscation=False)
try:
    if a.kind=='managed':
        if not a.obfuscar or not a.obfuscar.is_file():raise RuntimeError('PINNED_OBFUSCAR_REQUIRED')
        projects=['native-session-storage-tests/IMortal.NativeSessionStorage.Tests.csproj',
          'account-authentication-tests/IMortal.AccountAuthentication.Tests.csproj',
          'native-device-session-tests/IMortal.NativeDeviceSession.Tests.csproj',
          'account-authentication-host/IMortal.AccountAuthentication.Host.csproj']
        folders=['build',*['components/'+n for n in ['native-session-storage-tests','account-authentication-tests',
          'native-device-session-tests','account-authentication-host','account-authentication','native-device-session',
          'native-device-session-server','native-session-storage','desktop-device-keys']]]
        pins=source_snapshot(folders);inputs=work/'inputs';inputs.mkdir(mode=0o700)
        package_cache=Path.home()/'.nuget/packages'
        if not package_cache.is_dir():raise RuntimeError('OFFLINE_NUGET_CACHE_REQUIRED')
        for index,project in enumerate(projects):
            run(['dotnet','restore',root/'components'/project,'--source',package_cache],f'restore-{index}.log')
            run(['dotnet','build',root/'components'/project,'-c','Release','--no-restore','--no-incremental',
                '-p:UseAppHost=false','-o',inputs],f'build-{index}.log')
        listing=subprocess.run(['dotnet','--list-runtimes'],capture_output=True,text=True,check=True).stdout
        def framework(name):
            matches=re.findall(r'^'+re.escape(name)+r' (10\.\d+\.\d+) \[([^\]]+)\]$',listing,re.M)
            if len(matches)!=1:raise RuntimeError('EXACT_MANAGED_FRAMEWORK_REQUIRED')
            version,base=matches[0];return Path(base)/version
        candidate=output/'candidate'
        # SDK build-only manifests point at readable source assets. The host uses
        # UseStaticFiles, not MapStaticAssets. Keep those manifests private and
        # require the explicit already hardened webroot for software acceptance.
        omitted={}
        staged=work/'transform-input';staged.mkdir(mode=0o700)
        build_only={'IMortal.AccountAuthentication.Host.staticwebassets.endpoints.json',
                    'IMortal.AccountAuthentication.Host.staticwebassets.runtime.json'}
        foreign_static={'runtimes/browser-wasm/nativeassets/net9.0/e_sqlite3.a'}
        for path in inputs.rglob('*'):
            if not path.is_file():continue
            rel=path.relative_to(inputs)
            if rel.as_posix() in build_only|foreign_static:omitted[rel.as_posix()]=sha(path);continue
            dest=staged/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(path,dest)
        if not a.webroot or not (a.webroot.parent/'hardening-inventory.json').is_file():raise RuntimeError('EXPLICIT_HARDENED_WEBROOT_REQUIRED')
        web_inventory=json.loads((a.webroot.parent/'hardening-inventory.json').read_text())
        def web_current():
            for name,pin in web_inventory['files'].items():
                if sha(a.webroot/name)!=pin:raise RuntimeError('HARDENED_WEBROOT_DRIFT')
        web_current()
        run([sys.executable,root/'tools/release-hardening/harden-native-dotnet.py','--source',staged,'--output',candidate,
            '--private-work',work/'obfuscar','--tool',a.obfuscar,'--tool-sha256',a.tool_sha256,'--framework',framework('Microsoft.NETCore.App'),
            '--additional-framework',framework('Microsoft.AspNetCore.App'),'--profile','authentication','--include-synthetic-tests'],
            'transform.log')
        spec=importlib.util.spec_from_file_location('private_native_test',root/'tools/release-hardening/native_test_process.py')
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        suites={}
        for name in sorted(helper.SUITES):
            log=output/(name+'.log')
            with log.open('w') as stream:result=helper.run_suite(candidate,name,stream)
            if result.returncode:raise RuntimeError('TRANSFORMED_SUITE_FAILED: '+name)
            suites[name]=dict(passed=True,log=log.name)
        run([sys.executable,root/'scripts/test-authentication-obfuscation-host.py','--candidate',candidate,
             '--webroot',a.webroot,'--report',output/'host-smoke.json'],'host-smoke.log')
        inventory=json.loads((candidate/'native-obfuscation-inventory.json').read_text())
        for name,entry in inventory['modules'].items():
            if sha(candidate/name)!=entry['candidate'] or sha(inputs/name)!=entry['source']:raise RuntimeError('MANAGED_ARTIFACT_DRIFT')
        if source_snapshot(folders)!=pins:raise RuntimeError('MANAGED_SOURCE_DRIFT')
        web_current()
        report.update(accepted=True,source_sha256=pins,transformed_modules=len(inventory['modules']),
                      synthetic_test_suites=suites,obfuscar_sha256=sha(a.obfuscar),
                      private_maps_distributed=False,synthetic_assembly_not_distributable=True,
                      omitted_nonruntime_inputs=omitted,hardened_web_artifact_set_digest=web_inventory['artifactSetDigest'],
                      runtime_execution_platform='linux-x64',cross_platform_dependency_closure_accepted=False)
    else:
        if not a.sdk or not a.gradle_cache or not (a.sdk/'platforms/android-36/android.jar').is_file():raise RuntimeError('CACHED_ANDROID_TOOLCHAIN_REQUIRED')
        # --offline is a Gradle option, not a wrapper bootstrap option. Refuse
        # to invoke the wrapper unless its pinned distribution is already unpacked.
        wrapper=(root/'components/android/gradle/wrapper/gradle-wrapper.properties').read_text()
        match=re.search(r'distributionUrl=.*gradle-([0-9.]+)-(bin|all)\.zip',wrapper)
        if not match or not re.search(r'^distributionSha256Sum=[0-9a-f]{64}$',wrapper,re.M):raise RuntimeError('PINNED_GRADLE_METADATA_REQUIRED')
        version,kind=match.groups()
        cached=list((a.gradle_cache/'wrapper/dists'/('gradle-'+version+'-'+kind)).glob('*/gradle-'+version+'/bin/gradle'))
        if len(cached)!=1 or not cached[0].is_file() or cached[0].is_symlink():raise RuntimeError('CACHED_PINNED_GRADLE_DISTRIBUTION_REQUIRED')
        pins=source_snapshot(['components/android']);project=work/'android'
        shutil.copytree(root/'components/android',project,ignore=shutil.ignore_patterns('build','.gradle','local.properties','*.jks','*.keystore','*.p12','.env*','__pycache__'))
        (project/'local.properties').write_text('sdk.dir='+str(a.sdk)+'\n')
        run(['bash',project/'gradlew','--offline','--no-daemon','--no-build-cache',
             '-PimortalReleaseGuardRoot='+str(root),'-PimortalReleasePython='+sys.executable,
             ':signing-release-check:assembleRelease'],'android-build.log',cwd=project,timeout=300,
             extra=dict(GRADLE_USER_HOME=str(a.gradle_cache),ANDROID_HOME=str(a.sdk),ANDROID_SDK_ROOT=str(a.sdk)))
        apks=project/'signing-release-check/build/outputs/apk/release';reports=output/'apk-audit';reports.mkdir()
        run([sys.executable,root/'tools/release-hardening/audit-android-build-output.py','--apk-directory',apks,
             '--report-directory',reports],'apk-audit.log')
        shipped=output/'candidate';shipped.mkdir()
        hashes={}
        for path in apks.glob('*.apk'):
            shutil.copy2(path,shipped/path.name);hashes[path.name]=sha(path)
        mapping=project/'signing-release-check/build/outputs/mapping/release/mapping.txt'
        if not mapping.is_file():raise RuntimeError('R8_MAPPING_REQUIRED')
        original=[line for line in mapping.read_text().splitlines() if re.match(r'^com\.imortal\.auth\.[A-Za-z0-9_]+ -> ',line)]
        renamed=[line.split(' -> ')[0] for line in original if line.split(' -> ')[0]!=line.split(' -> ')[1].rstrip(':')]
        required=set(re.findall(r'^-keep,allowoptimization,allowobfuscation class (com\.imortal\.auth\.[A-Za-z0-9_]+) \{',
            (project/'signing-release-check/proguard-rules.pro').read_text(),re.M))
        if not required or not required<=set(renamed):raise RuntimeError('REQUIRED_NATIVE_IDENTIFIERS_NOT_RENAMED')
        if source_snapshot(['components/android'])!=pins:raise RuntimeError('ANDROID_SOURCE_DRIFT')
        report.update(accepted=True,source_sha256=pins,apk_sha256=hashes,renamed_native_roots=renamed,
                      private_mapping_sha256=sha(mapping),mapping_distributed=False,
                      unsigned_inspection_harness_only=True,production_wallet_app=False)
except Exception as error:
    # Fixed wrapper codes only; subprocess output stays in local private logs.
    code=str(error)
    report['failure']=code if re.fullmatch(r'[A-Z_]+(?:: [A-Za-z0-9_.-]+)?',code) else 'NATIVE_REFRESH_NOT_ACCEPTED'
finally:
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({k:report[k] for k in ('scope','kind','accepted','production_ready')}))
raise SystemExit(0 if report['accepted'] else 1)
