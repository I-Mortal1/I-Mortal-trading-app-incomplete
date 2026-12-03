#!/usr/bin/env python3
"""Package current hardened account-access candidates; never deploy or activate."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

ROOT=Path(__file__).resolve().parents[2]
base=load('account_access_base',Path(__file__).with_name('harden-project.py'))
services=load('account_access_services',Path(__file__).with_name('account_access_services.py'))


def package(root,output,review,run):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    output=base.fresh_output(root,output)
    logdir=base.fresh_output(root,output.with_name(output.name+'-logs'))
    mail=review.mail;snapshots={}
    def raw(name,limit=1024*1024):
        value=mail.public_file(root,name,limit);snapshots[name]=hashlib.sha256(value).hexdigest();return value
    def document(name):return json.loads(raw(name))
    plan=document('deployment/registration-core/activation/titan-mail.pending.json')
    core_base=str(Path(plan['software_evidence_report']).parent/'compiled-candidate')
    core_raw=raw(core_base+'/inventory.json');core=json.loads(core_raw)
    if core.get('profile')!='all' or core.get('release_approved') is not False:raise ValueError('REVIEWED_SOURCE_FREE_CORE_REQUIRED')
    selected,extra_snapshots=services.select(root,mail,base.outputs,core,hashlib.sha256(core_raw).hexdigest())
    snapshots.update(extra_snapshots)
    native_plan=document(review.PLAN);native=document(native_plan['software_evidence_report'])
    native_base=str(Path(native_plan['software_evidence_report']).parent/'obfuscated-candidate')
    if not base.MANAGED.issubset(native['transformed_module_sha256']):raise ValueError('MANAGED_AUTHENTICATION_REQUIRED')
    def browser_sources():
        result={};folder=root/'components/account-authentication-host/wwwroot'
        for path in sorted(folder.rglob('*')):
            if path.suffix.lower() not in ('.js','.mjs','.css','.html','.json'):continue
            if path.name.lower() in ('credentials.json','secrets.json') or path.name.lower().startswith('appsettings.'):
                raise ValueError('PRIVATE_BROWSER_INPUT_DENIED')
            name=path.relative_to(root).as_posix()
            result[name]=hashlib.sha256(mail.public_file(root,name,32*1024*1024)).hexdigest()
        if not result:raise ValueError('BROWSER_SOURCE_REQUIRED')
        return result
    browser_snapshot=browser_sources()
    # All supplemental source, ABI, report-to-byte and no-skip checks precede output.
    output.mkdir(mode=0o700);logdir.mkdir(mode=0o700)
    marker=output/'INCOMPLETE_DO_NOT_DEPLOY.txt'
    marker.write_text('Unapproved account-access candidates. Never deploy or release keys.\n')
    hashes={}
    def copy(name,target,expected):
        hashes[target]=base.copy_verified(root,name,output/target,expected,mail.public_file)
    for name,digest in core['artifacts'].items():
        base.artifact_name(name);copy(core_base+'/'+name,'python-core/'+name,digest)
    (output/'python-core/inventory.json').write_bytes(core_raw)
    hashes['python-core/inventory.json']=hashlib.sha256(core_raw).hexdigest()
    for name in sorted(base.MANAGED):copy(native_base+'/'+name,'managed/'+name,native['transformed_module_sha256'][name])
    for name,row in selected.items():
        for field in ('artifact','inventory','acceptance'):
            source=row[field];filename='software-acceptance.json' if field=='acceptance' else Path(source).name
            copy(source,'services/'+name+'/'+filename,snapshots[source])
    with (logdir/'web-build.log').open('w') as log:
        run(['node',str(root/'tools/release-hardening/harden-web.mjs'),'--source',str(root/'components/account-authentication-host/wwwroot'),
             '--output',str(output/'browser')],cwd=root,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=600)
    web=mail.document(root,(output/'browser/hardening-inventory.json').relative_to(root).as_posix())
    if (web.get('protocol')!='imortal-web-hardening-inventory-v2'
            or web.get('tool')!={'name':'esbuild','version':'0.28.2'}
            or web.get('obfuscator')!={'name':'javascript-obfuscator','version':'5.9.0'}):raise ValueError('PINNED_BROWSER_HARDENING_REQUIRED')
    for flag in ('sourceMapsPublished','signingPerformed','workloadAttested','productionReady','liveSigningEnabled'):
        if web.get(flag) is not False:raise ValueError('BROWSER_CANNOT_APPROVE_DEPLOYMENT')
    files=web.get('files')
    if type(files) is not dict or not files or len(files)>10000:raise ValueError('COMPLETE_BROWSER_FILE_MAP_REQUIRED')
    expected={name for name in files if not name.startswith('vendor/') and Path(name).suffix.lower() in ('.js','.mjs')}
    transformed=web.get('obfuscatedFiles')
    if type(transformed) is not list or any(type(n) is not str for n in transformed) or len(set(transformed))!=len(transformed) or set(transformed)!=expected:
        raise ValueError('ALL_FIRST_PARTY_BROWSER_CODE_MUST_BE_TRANSFORMED')
    transformed_count=len(expected)+sum(not name.startswith('vendor/') and Path(name).suffix.lower()=='.css' for name in files)
    if type(web.get('transformedFiles')) is not int or web['transformedFiles']!=transformed_count:
        raise ValueError('EXACT_BROWSER_TRANSFORMATION_COUNT_REQUIRED')
    for name,digest in files.items():
        base.outputs.relative_name(name)
        if base.outputs.private_or_source_artifact(name):
            raise ValueError('PRIVATE_OR_SOURCE_ARTIFACT_DENIED')
        if type(digest) is not str or not base.outputs.HEX.fullmatch(digest):raise ValueError('BROWSER_HASH_REQUIRED')
        hashes['browser/wwwroot/'+name]=digest
    metadata='browser/hardening-inventory.json'
    hashes[metadata]=hashlib.sha256(mail.public_file(root,(output/metadata).relative_to(root).as_posix(),1024*1024)).hexdigest()
    base.outputs.closed_tree(output/'browser',{'hardening-inventory.json',*('wwwroot/'+name for name in files)})
    # Actual unchanged Obfuscar host must refuse production before operator config.
    guard=run(['/usr/bin/dotnet',str(root/native_base/'IMortal.AccountAuthentication.Host.dll')],
        cwd=logdir,env={'PATH':'/usr/bin:/bin','DOTNET_ENVIRONMENT':'Production'},capture_output=True,text=True,check=False,timeout=20)
    message='This authentication host uses volatile development storage and must not run in production.'
    if guard.returncode==0 or guard.stdout or message not in guard.stderr:raise ValueError('PRODUCTION_HOST_REFUSAL_REQUIRED')
    (logdir/'production-refusal.log').write_text(guard.stderr)
    if browser_sources()!=browser_snapshot:raise ValueError('BROWSER_SOURCE_CHANGED')
    services.unchanged(root,mail,snapshots)
    if review.check(root)['evidence_consistent'] is not True:raise ValueError('CORE_EVIDENCE_CHANGED')
    for name,digest in hashes.items():
        payload=mail.public_file(root,(output/name).relative_to(root).as_posix(),256*1024*1024)
        base.outputs.assert_public_content(name,payload)
        if hashlib.sha256(payload).hexdigest()!=digest:
            raise ValueError('PACKAGED_BYTES_CHANGED')
    base.outputs.closed_tree(output,set(hashes)|{'INCOMPLETE_DO_NOT_DEPLOY.txt'})
    report=dict(scope='account-access-hardening-candidate-not-tee-or-release-approval',files=hashes,
        compiled_core_modules=len(core['artifacts']),supplemental_services=selected,managed_modules=len(base.MANAGED),
        first_party_browser_modules=len(expected),all_selected_server_sources_omitted=True,production_host_refusal_tested=True,
        current_source_and_artifact_consistency_verified=True,reused_core_managed_bytes_are_not_new_test_runs=True,
        new_services_integrated_into_production_host=False,complete_installed_packages=False,
        browser_ui_runs_in_tee=False,device_owner_keys_must_remain_in_local_secure_hardware=True,
        python_full_identifier_obfuscation=False,all_platform_identifier_obfuscation_accepted=False,
        tee_workload_and_channel_verified=False,production_providers_enrolled=False,
        all_release_surfaces_accepted=False,release_approved=False,production_ready=False,
        registration_activated=False,live_signing_enabled=False,cloud_resources_modified=False,
        pending=['accepted protected host/provider composition and SNP/vTPM workload/channel',
                 'fresh email-proof issuer and durable notification/cancellation services',
                 'indexed production account/session/recovery state and restore acceptance',
                 'actual five-platform native/installed application and Apple Xcode acceptance',
                 'Python/Apple identifier transformation acceptance and final measured release'])
    (output/'account-access-manifest.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--require-complete',action='store_true')
    args=parser.parse_args();review=base.load_review(ROOT)
    report=package(ROOT,args.output,review,subprocess.run)
    print(json.dumps({'candidate_created':True,'supplemental_services':len(report['supplemental_services']),
                      'production_host_refusal_tested':True,'production_ready':False}))
    return 1 if args.require_complete else 0


if __name__=='__main__':raise SystemExit(main())
