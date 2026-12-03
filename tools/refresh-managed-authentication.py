"""Fresh local managed build, transformation and software evidence; never deploys.

Preserves pending selections. Private build/maps remain outside the candidate.
Selected-source consistency is not complete SDK/dependency build provenance.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
PROJECTS=[('account-authentication-host','IMortal.AccountAuthentication.Host'),
          ('native-session-storage-tests','IMortal.NativeSessionStorage.Tests'),
          ('account-authentication-tests','IMortal.AccountAuthentication.Tests'),
          ('native-device-session-tests','IMortal.NativeDeviceSession.Tests')]


def finalize_software_evidence(out,work,inventory,counts,report,review):
    """Bind fresh software evidence only; never enroll or renew old selections."""
    for name in ('pre-transform-candidate','transformed-tests.json','verification.json'):
        target=out/name
        if target.exists() or target.is_symlink():raise FileExistsError('FRESH_MANAGED_EVIDENCE_OUTPUT_REQUIRED')
    if (type(counts) is not dict or set(counts)!=review.SUITES
            or any(type(row) is not dict or set(row)!={'checks','passed'}
                   or row['passed'] is not True or type(row['checks']) is not int
                   or not 0<row['checks']<=10000000 for row in counts.values())):
        raise ValueError('EXACT_SUCCESSFUL_MANAGED_SUITES_REQUIRED')
    counts={name:dict(row) for name,row in counts.items()}
    tool_pin=inventory.get('transformer_executable_sha256')
    if (type(tool_pin) is not str or not re.fullmatch('[0-9a-f]{64}',tool_pin)
            or inventory.get('transformer_uses_retained_input_paths') is not True
            or ('transformer_executable_sha256' in report and report['transformer_executable_sha256']!=tool_pin)):
        raise ValueError('TRANSFORMER_INVENTORY_PIN_REQUIRED')
    entries=inventory.get('modules')
    if type(entries) is not dict or set(entries)!=review.MODULES:
        raise ValueError('EXACT_MANAGED_MODULE_SET_REQUIRED')
    captured={}
    for name,pair in entries.items():
        if (type(pair) is not dict or set(pair)!={'source','candidate'}
                or any(type(v) is not str or not re.fullmatch('[0-9a-f]{64}',v) for v in pair.values())):
            raise ValueError('EXACT_MANAGED_MODULE_PAIR_REQUIRED')
        raw=review.mail.public_file(work,'maps/pre-transform-candidate/'+name,256*1024*1024)
        if hashlib.sha256(raw).hexdigest()!=pair['source']:raise ValueError('RETAINED_MANAGED_MODULE_MISMATCH')
        captured[name]=raw
    evidence={name+'-transformed-tests.log':review.mail.public_file(out,name+'-transformed-tests.log',1024*1024)
              for name in review.SUITES}
    for name,raw in evidence.items():
        suite=name.removesuffix('-transformed-tests.log')
        if review.managed_check_count(raw.decode('utf-8'),suite=suite)!=counts[suite]['checks']:
            raise ValueError('TRANSFORMED_TEST_COVERAGE_CHANGED')
    originals=out/'pre-transform-candidate';originals.mkdir(mode=0o700)
    for name,raw in captured.items():
        with (originals/name).open('xb') as stream:stream.write(raw)
    with (out/'transformed-tests.json').open('x') as stream:
        stream.write(json.dumps({'suites':counts,'hardware_attestation_verified':False,
            'production_ready':False,'live_signing_enabled':False},indent=2)+'\n')
    evidence['transformed-tests.json']=review.mail.public_file(out,'transformed-tests.json',1024*1024)
    report['pre_transform_module_sha256']={name:pair['source'] for name,pair in entries.items()}
    report['transformer_executable_sha256']=tool_pin
    report['transformed_test_evidence_sha256']={name:hashlib.sha256(raw).hexdigest() for name,raw in evidence.items()}
    with (out/'verification.json').open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')


def repository_input(path):
    # Normalize lexical ".." segments without following filesystem links.
    path = Path(os.path.abspath(path))
    if not path.is_relative_to(ROOT) or path.resolve(strict=True) != path or not path.is_file():
        raise RuntimeError('UNLINKED_SOURCE_INPUT_REQUIRED')
    return path


def build_source_snapshot():
    pending=[ROOT/'components'/folder/(name+'.csproj') for folder,name in PROJECTS]
    projects=set();files=set()
    while pending:
        project=repository_input(pending.pop())
        if project in projects:continue
        projects.add(project);files.add(project)
        for p in project.parent.rglob('*.cs'):
            if not {'bin','obj'}.intersection(p.relative_to(project.parent).parts):files.add(p)
        for item in ET.parse(project).iter():
            if item.tag not in ('ProjectReference','Compile') or 'Include' not in item.attrib:continue
            value=item.attrib['Include']
            if not value or any(token in value for token in ('$', '@(', '%', '*', '?', ';')):
                raise RuntimeError('UNRESOLVED_SOURCE_INPUT')
            path=repository_input(project.parent/value)
            if item.tag=='ProjectReference':pending.append(path)
            else:files.add(path)
    files.update(p for p in (ROOT/'build').rglob('*') if p.suffix in ('.props','.targets'))
    if any(p.resolve()!=p or not p.is_file() or not p.is_relative_to(ROOT) for p in files):raise RuntimeError('UNLINKED_SOURCE_INPUT_REQUIRED')
    return {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--private-work',type=Path,required=True)
    parser.add_argument('--tool',type=Path,required=True)
    parser.add_argument('--tool-sha256',required=True)
    parser.add_argument('--package-cache',type=Path,required=True)
    args=parser.parse_args();out,work=args.output,args.private_work
    if not re.fullmatch('[0-9a-f]{64}',args.tool_sha256):raise SystemExit('EXPLICIT_TRANSFORMER_PIN_REQUIRED')
    for p in (out,work,args.tool,args.package_cache):
        if not p.is_absolute() or p.resolve()!=p:raise SystemExit('CANONICAL_PATHS_REQUIRED')
    if out.exists() or work.exists() or not out.is_relative_to(ROOT/'artifacts') or out==ROOT/'artifacts' or out==work or out in work.parents or work in out.parents:
        raise SystemExit('FRESH_SEPARATE_ARTIFACT_AND_PRIVATE_WORK_REQUIRED')
    package_cache=args.package_cache
    if not package_cache.is_dir():raise SystemExit('EXISTING_PUBLIC_PACKAGE_CACHE_REQUIRED')
    if not args.tool.is_file():
        raise SystemExit('TRANSFORMER_PIN_MISMATCH')
    with args.tool.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != args.tool_sha256:
            raise SystemExit('TRANSFORMER_PIN_MISMATCH')
    spec=importlib.util.spec_from_file_location('managed_readiness',ROOT/'deployment/registration-core/activation/check-registration-readiness.py')
    review=importlib.util.module_from_spec(spec);spec.loader.exec_module(review)
    sources={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in review.SOURCES}
    graph=build_source_snapshot()
    out.mkdir(mode=0o700);work.mkdir(mode=0o700);(work/'tmp').mkdir(mode=0o700)
    raw=work/'raw';raw.mkdir(mode=0o700)
    env=dict(PATH='/usr/bin:/bin',LANG='C.UTF-8',DOTNET_ROOT='/usr/lib/dotnet',
        DOTNET_CLI_HOME=str(work/'cli'),NUGET_PACKAGES=str(package_cache),TMPDIR=str(work/'tmp'),
        PYTHONPYCACHEPREFIX=str(work/'python-cache'),
        DOTNET_CLI_TELEMETRY_OPTOUT='1',DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1',MSBUILDDISABLENODEREUSE='1')
    # Restore from the supplied local package cache. Missing packages fail restore.
    nuget=work/'NuGet.Config'
    nuget.write_text(
        '<configuration><packageSources><clear/></packageSources></configuration>',
        encoding='utf-8',
    )
    def run(argv,log,timeout=240):
        with (out/log).open('w') as stream:
            result=subprocess.run([str(v) for v in argv],cwd=ROOT,env=env,stdout=stream,stderr=subprocess.STDOUT,timeout=timeout)
        if result.returncode:raise RuntimeError('LOCAL_MANAGED_CHECK_FAILED:'+log)
        return (out/log).read_text()
    for folder,name in PROJECTS:
        project=ROOT/'components'/folder/(name+'.csproj')
        destination=work/'build'/name
        run(['dotnet','build',project,'--configuration','Release','--artifacts-path',work/'intermediate',
             '--output',destination,'--configfile',nuget,'-nodeReuse:false',
             '-p:UseSharedCompilation=false'],name+'-build.log')
        for p in destination.rglob('*'):
            if p.is_symlink():raise RuntimeError('BUILD_LINK_DENIED')
            if not p.is_file():continue
            allowed=(p.suffix in ('.dll','.so','.dylib') or p.name.endswith(('.deps.json','.runtimeconfig.json'))
                     or p.name in ('native-session-activation.fixture.json','native-session-envelope.fixture.json')
                     or p.name in {n for _,n in PROJECTS[1:]})
            if not allowed:continue
            relative=p.relative_to(destination);target=raw/relative
            target.parent.mkdir(parents=True,exist_ok=True)
            if target.exists() and target.read_bytes()!=p.read_bytes():raise RuntimeError('INCONSISTENT_SHARED_BUILD_DEPENDENCY')
            shutil.copyfile(p,target)
    counts={};raw_counts={}
    for _,name in PROJECTS[1:]:
        log=run(['dotnet',raw/(name+'.dll')],name+'-raw-tests.log')
        raw_counts[name]=review.managed_check_count(log,suite=name)
    versions=subprocess.run(['dotnet','--list-runtimes'],capture_output=True,text=True,check=True,env=env).stdout.splitlines()
    def framework(name):
        matches=[line.split() for line in versions if line.startswith(name+' ')]
        if len(matches)!=1:raise RuntimeError('EXACT_INSTALLED_FRAMEWORK_REQUIRED')
        _,version,parent=matches[0];return Path(parent.strip('[]'))/version
    candidate=out/'obfuscated-candidate'
    run([sys.executable,ROOT/'tools/release-hardening/harden-native-dotnet.py','--source',raw,
         '--output',candidate,'--private-work',work/'maps','--tool',args.tool,'--tool-sha256',args.tool_sha256,
         '--framework',framework('Microsoft.NETCore.App'),'--additional-framework',framework('Microsoft.AspNetCore.App'),
         '--profile','authentication','--include-synthetic-tests'],'transformation.log')
    for _,name in PROJECTS[1:]:
        log=run(['dotnet',candidate/(name+'.dll')],name+'-transformed-tests.log')
        count=review.managed_check_count(log,suite=name)
        if count!=raw_counts[name]:raise RuntimeError('TRANSFORMED_TEST_COVERAGE_CHANGED')
        counts[name]={'checks':count,'passed':True}
    if any(hashlib.sha256((ROOT/p).read_bytes()).hexdigest()!=h for p,h in sources.items()):raise RuntimeError('SOURCE_CHANGED_DURING_REVIEW')
    if build_source_snapshot()!=graph:raise RuntimeError('BUILD_SOURCE_GRAPH_CHANGED')
    (out/'build-source-snapshot.json').write_text(json.dumps({'repository_sources':graph,
        'sdk_or_dependency_source_provenance_complete':False},indent=2)+'\n')
    inventory=json.loads((candidate/'native-obfuscation-inventory.json').read_text())
    closure={'protocol':'imortal-native-candidate-closure-v1','candidate':candidate.relative_to(ROOT).as_posix(),
        'files':{p.relative_to(candidate).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in candidate.rglob('*') if p.is_file()},
        'production_ready':False,'registration_activated':False,'live_signing_enabled':False,'complete_build_provenance_verified':False}
    (out/'candidate-closure.json').write_text(json.dumps(closure,indent=2)+'\n')
    report={'scope':'local-transformed-managed-software-review-only','obfuscator':'Obfuscar 2.2.50',
        'source_sha256':sources,'transformed_module_sha256':{k:v['candidate'] for k,v in inventory['modules'].items()},
        'transformed_suites':counts,'obfuscated_checks_passed':sum(v['checks'] for v in counts.values()),
        'normal_native_checks_passed':raw_counts['IMortal.NativeDeviceSession.Tests'],
        'complete_managed_source_build_provenance_verified':False,'release_approved':False,'production_ready':False,
        'registration_activated':False,'live_signing_enabled':False,'cloud_resources_modified':False,
        'native_hardware_acceptance_performed':False,'apple_xcode_acceptance_performed':False,
        'full_identifier_obfuscation':False,'private_maps_distributed':False}
    finalize_software_evidence(out,work,inventory,counts,report,review)
    print(json.dumps({'managed_transformed_checks':report['obfuscated_checks_passed'],'production_ready':False}))


if __name__=='__main__':main()
