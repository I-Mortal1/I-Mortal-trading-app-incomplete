#!/usr/bin/env python3
"""Assemble supported hardened candidates; never sign, deploy or authorize access.

Existing Python/.NET bytes are reused only after the current source/artifact
consistency gate passes. This is local consistency, not trusted release approval.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import zipfile

spec=importlib.util.spec_from_file_location('project_outputs',Path(__file__).with_name('project_outputs.py'))
outputs=importlib.util.module_from_spec(spec);spec.loader.exec_module(outputs)
spec=importlib.util.spec_from_file_location('project_native_custody',Path(__file__).with_name('native_key_custody.py'))
native_custody=importlib.util.module_from_spec(spec);spec.loader.exec_module(native_custody)

ROOT=Path(__file__).resolve().parents[2]
MANAGED={name+'.dll' for name in ('IMortal.DeviceKeys','IMortal.NativeDeviceSession',
    'IMortal.NativeSessionStorage','IMortal.AccountAuthentication',
    'IMortal.NativeDeviceSession.Server','IMortal.AccountAuthentication.Host')}
PENDING=[
    'Apple compatible identifier transformation, Xcode/archive and device acceptance',
    'Python compilation is not full identifier obfuscation',
    'Final Windows Linux Android iOS macOS installed application and hardware acceptance',
    'Go Rust core bootstrap and immutable-image transformed conformance acceptance',
    'Complete dependency packaging, provenance, signing and measured deployment acceptance']


def fresh_output(root,output):
    root=Path(root).resolve(strict=True);output=Path(output)
    if (not output.is_absolute() or output.resolve()!=output or output==root/'artifacts'
            or not output.is_relative_to(root/'artifacts') or output.exists()):
        raise ValueError('FRESH_CANONICAL_ARTIFACT_DIRECTORY_REQUIRED')
    if not output.parent.is_dir():raise ValueError('EXISTING_ARTIFACT_PARENT_REQUIRED')
    return output


def load_review(root):
    path=root/'deployment/registration-core/activation/check-registration-readiness.py'
    spec=importlib.util.spec_from_file_location('project_registration_review',path)
    review=importlib.util.module_from_spec(spec);spec.loader.exec_module(review)
    if review.check(root)['evidence_consistent'] is not True:
        raise ValueError('CURRENT_PROTECTED_ARTIFACT_EVIDENCE_REQUIRED')
    return review


def artifact_name(name):
    if (type(name) is not str or not name or '\\' in name or '\0' in name
            or PurePosixPath(name).is_absolute() or any(p in ('','.','..') for p in name.split('/'))
            or PurePosixPath(name).as_posix()!=name or not name.endswith('.so')):
        raise ValueError('SOURCE_FREE_RELATIVE_PYTHON_ARTIFACT_REQUIRED')
    return name


def copy_verified(root,relative,destination,digest,reader,native_reports=None):
    # Public reviewed artifacts only; no operator credential or device key path.
    raw=reader(root,relative,32*1024*1024)
    if hashlib.sha256(raw).hexdigest()!=digest:raise ValueError('CANDIDATE_HASH_MISMATCH')
    outputs.assert_public_content(destination.name,raw)
    if destination.suffix.lower()=='.so' or raw.startswith((b'\x7fELF',b'!<arch>\n')):
        report=native_custody.inspect_bytes(raw)
        if report.get('no_known_forbidden_symbols') is not True or report.get('artifact_sha256')!=digest:
            raise ValueError('NATIVE_PRIVATE_KEY_API_REJECTED')
        if native_reports is not None:native_reports[relative]=report
    destination.parent.mkdir(parents=True,exist_ok=True);destination.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


PROTECTED_IMAGE_PLAN='deployment/registration-core/activation/shared-recovery-image.pending.json'
PROTECTED_IMAGE_FILES={'image.squashfs','manifest.json','software-review.json'}


def protected_image_selection(root,review):
    mail=review.mail;plan=mail.document(root,PROTECTED_IMAGE_PLAN)
    if (plan.get('protocol')!='imortal-shared-recovery-component-image-pending-v1'
            or type(plan.get('shared_component_count')) is not int or plan['shared_component_count']!=8
            or type(plan.get('supplemental_service_count')) is not int or plan['supplemental_service_count']!=11):
        raise ValueError('COMPLETE_PROTECTED_RECOVERY_IMAGE_REQUIRED')
    for flag in ('enabled','release_approved','production_ready','registration_activated','recovery_activated',
                 'key_release_enabled','live_signing_enabled','hardware_attestation_verified'):
        if plan.get(flag) is not False:raise ValueError('UNAPPROVED_PROTECTED_IMAGE_REQUIRED')
    selected=mail.document(root,plan['review'])
    core_plan=mail.document(root,'deployment/registration-core/activation/titan-mail.pending.json')
    core_path=str(PurePosixPath(core_plan['software_evidence_report']).parent/'compiled-candidate/inventory.json')
    core=mail.document(root,core_path)
    artifacts=core.get('artifacts')
    if type(artifacts) is not dict or not 1<=len(artifacts)<=256:
        raise ValueError('NONEMPTY_PYTHON_ARTIFACT_MAP_REQUIRED')
    for name in artifacts:artifact_name(name)
    expected_modules=len(artifacts)+plan['supplemental_service_count']
    if (selected.get('image_sha256')!=plan['image_sha256']
            or selected.get('manifest_sha256')!=plan['manifest_sha256']
            or type(selected.get('runtime_tests_passed')) is not int or selected['runtime_tests_passed']<187
            or selected.get('recovery_mail_checks_included') is not True
            or type(selected.get('compiled_modules_loaded')) is not int or selected['compiled_modules_loaded']!=expected_modules
            or type(selected.get('packaged_libraries_loaded')) is not int or selected['packaged_libraries_loaded']!=6
            or selected.get('source_fallback') is not False):
        raise ValueError('COMPLETE_PROTECTED_IMAGE_REVIEW_REQUIRED')
    for flag in ('release_approved','production_ready','registration_activated','recovery_activated',
                 'key_release_enabled','live_signing_enabled','hardware_attestation_verified'):
        if selected.get(flag) is not False:raise ValueError('UNAPPROVED_PROTECTED_IMAGE_REVIEW_REQUIRED')
    return plan,selected


def verify_protected_payloads(root,output,hashes,reader):
    """Recheck closed protected trees and every pinned file; no activation."""
    folders = ('python-candidate','managed-candidate','protected-recovery-image')
    if type(hashes) is not dict or not 1 <= len(hashes) <= 20000:
        raise ValueError('PROTECTED_PAYLOAD_REQUIRED')
    for name, pin in hashes.items():
        outputs.relative_name(name)
        if (not any(name.startswith(folder + '/') for folder in folders)
                or type(pin) is not str or not outputs.HEX.fullmatch(pin)):
            raise ValueError('INVALID_PROTECTED_PAYLOAD_PIN')
    expected_trees = {}
    for folder in folders:
        expected={name.removeprefix(folder+'/') for name in hashes if name.startswith(folder+'/')}
        if not expected:raise ValueError('PROTECTED_PAYLOAD_REQUIRED')
        if folder=='managed-candidate' and expected!=MANAGED:raise ValueError('EXACT_MANAGED_MODULES_REQUIRED')
        if folder=='protected-recovery-image' and expected!=PROTECTED_IMAGE_FILES:raise ValueError('EXACT_PROTECTED_IMAGE_FILES_REQUIRED')
        expected_trees[folder] = expected
        outputs.closed_tree(output/folder,expected)
    for name,pin in hashes.items():
        path=output/name
        raw=reader(root,path.relative_to(root).as_posix(),32*1024*1024)
        if hashlib.sha256(raw).hexdigest()!=pin:raise ValueError('PROTECTED_PAYLOAD_CHANGED_DURING_REVIEW')
        outputs.assert_public_content(path.name,raw)
    for folder, expected in expected_trees.items():
        outputs.closed_tree(output / folder, expected)


def verify_bundle_boundary(root,output,protected,generated,reader,*,report_written=False):
    """Close the entire candidate, including otherwise unreviewed siblings."""
    controls={'INCOMPLETE_DO_NOT_DEPLOY.txt','web-build.log','agent-build.log','demo-build.log'}
    if report_written:controls.add('project-hardening-report.json')
    protected_names = set(protected)
    generated_names = set(generated)
    if (protected_names & generated_names or protected_names & controls
            or generated_names & controls):
        raise ValueError('DUPLICATE_BUNDLE_ARTIFACT_CLAIM')
    expected = protected_names | generated_names | controls
    for name in expected:outputs.relative_name(name)
    outputs.closed_tree(output,expected)
    for name in controls:
        raw=reader(root,(output/name).relative_to(root).as_posix(),1024*1024)
        outputs.assert_public_content(name,raw)
    outputs.closed_tree(output,expected)


def publish_report(output,report):
    """Publish complete local evidence exclusively; never grants release approval."""
    destination=output/'project-hardening-report.json'
    data=(json.dumps(report,indent=2,allow_nan=False)+'\n').encode('utf-8')
    outputs.assert_public_content(destination.name,data)
    descriptor,name=tempfile.mkstemp(prefix='.report-staging-',dir=output)
    temporary=Path(name)
    try:
        with os.fdopen(descriptor,'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # Same-filesystem link is atomic and refuses any existing destination,
        # including a symlink. Do not use replace(), which overwrites evidence.
        os.link(temporary,destination)
    finally:
        temporary.unlink()


def isolated_python_command(script,*arguments):
    """Do not reintroduce ambient imports or a bypassed cache in build children."""
    command=[sys.executable,'-I','-B']
    if sys.pycache_prefix is not None:
        command.extend(['-X','pycache_prefix='+sys.pycache_prefix])
    return command+[str(script),*map(str,arguments)]


def assemble(root,output,review,run):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    output=fresh_output(root,output)
    # Read all pinned inventories before creating output. The review already
    # checks current source and exact artifacts; no old image approval is reused.
    mail=review.mail
    mail_plan=mail.document(root,'deployment/registration-core/activation/titan-mail.pending.json')
    python_base=str(PurePosixPath(mail_plan['software_evidence_report']).parent/'compiled-candidate')
    inventory=mail.document(root,python_base+'/inventory.json')
    if inventory.get('profile')!='all' or inventory.get('release_approved') is not False:
        raise ValueError('UNAPPROVED_ALL_MODULE_PYTHON_CANDIDATE_REQUIRED')
    native_plan=mail.document(root,review.PLAN)
    native_base=str(PurePosixPath(native_plan['software_evidence_report']).parent/'obfuscated-candidate')
    native_report=mail.document(root,native_plan['software_evidence_report'])
    native_hashes=native_report['transformed_module_sha256']
    if not MANAGED.issubset(native_hashes):raise ValueError('ALL_MANAGED_AUTH_MODULES_REQUIRED')
    if type(inventory.get('artifacts')) is not dict or not inventory['artifacts']:raise ValueError('NONEMPTY_PYTHON_ARTIFACT_MAP_REQUIRED')
    for name in inventory['artifacts']:artifact_name(name)
    image_plan,image_review=protected_image_selection(root,review)
    selected_documents={
        'deployment/registration-core/activation/titan-mail.pending.json':mail_plan,
        python_base+'/inventory.json':inventory,
        review.PLAN:native_plan,
        native_plan['software_evidence_report']:native_report,
        PROTECTED_IMAGE_PLAN:image_plan,image_plan['review']:image_review}
    # Freeze values, not references to mutable dictionaries supplied by a reader.
    selected_snapshot=json.dumps(selected_documents,sort_keys=True,allow_nan=False)
    output.mkdir(mode=0o700)
    marker=output/'INCOMPLETE_DO_NOT_DEPLOY.txt';marker.write_text('Unapproved staging. Never deploy or release keys from this candidate.\n')
    hashes={};native_reports={}
    for field,name in (('image','image.squashfs'),('manifest','manifest.json'),('review','software-review.json')):
        relative='protected-recovery-image/'+name
        hashes[relative]=copy_verified(root,image_plan[field],output/relative,image_plan[field+'_sha256'],mail.public_file,native_reports)
    for name,digest in inventory['artifacts'].items():
        artifact_name(name)
        relative=python_base+'/'+name
        target=output/'python-candidate'/name
        hashes['python-candidate/'+name]=copy_verified(root,relative,target,digest,mail.public_file,native_reports)
    for name in sorted(MANAGED):
        hashes['managed-candidate/'+name]=copy_verified(root,native_base+'/'+name,
            output/'managed-candidate'/name,native_hashes[name],mail.public_file,native_reports)
    inventory_raw=mail.public_file(root,python_base+'/inventory.json',1024*1024)
    (output/'python-candidate/inventory.json').write_bytes(inventory_raw)
    hashes['python-candidate/inventory.json']=hashlib.sha256(inventory_raw).hexdigest()
    components=output/'components';components.mkdir()
    commands=[
      ('web',['node',str(root/'tools/release-hardening/harden-web.mjs'),'--source',str(root/'components/account-authentication-host/wwwroot'),'--output',str(components/'account-authentication-host')]),
      ('agent',['node',str(root/'tools/release-hardening/harden-agent.mjs'),'--source',str(root/'components/local-trading-agent'),'--output',str(components/'local-trading-agent'),'--runtime-role','protected-broker']),
      ('demo',isolated_python_command(root/'tools/demo-export/build.py','--output',output/'connected-demo','--archive',output/'I-Mortal-obfuscated-demo.zip'))]
    for name,command in commands:
        with (output/(name+'-build.log')).open('w') as log:
            run(command,cwd=root,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=600)
    # Recheck before publishing the assembly report. Failure leaves the marker.
    if review.check(root)['evidence_consistent'] is not True:raise ValueError('PROTECTED_SOURCE_OR_EVIDENCE_CHANGED')
    verify_protected_payloads(root,output,hashes,mail.public_file)
    generated_hashes=outputs.verify_generated(root,output,mail)
    # Generated verification may take minutes. Recheck after it, and bind the
    # selection to the original inventories rather than any new consistent set.
    current_documents={name:mail.document(root,name) for name in selected_documents}
    if json.dumps(current_documents,sort_keys=True,allow_nan=False)!=selected_snapshot:
        raise ValueError('SELECTED_EVIDENCE_CHANGED')
    if review.check(root)['evidence_consistent'] is not True:
        raise ValueError('PROTECTED_SOURCE_OR_EVIDENCE_CHANGED')
    # Recheck ALL protected payloads after potentially slow output verification.
    verify_protected_payloads(root,output,hashes,mail.public_file)
    outputs.verify_generated_snapshot(root,output,generated_hashes,mail.public_file)
    verify_bundle_boundary(root,output,hashes,generated_hashes,mail.public_file)
    report=dict(scope='project-wide-supported-hardening-candidate-not-release-approval',
        packaged_runtime_roles={'components/local-trading-agent':'protected-broker'},
        broker_bundle_agent_or_model_mount_allowed=False,
        native_custody_checks=native_reports,native_custody_checks_are_hardware_acceptance=False,
        generated_artifact_hashes=generated_hashes,generated_outputs_verified=True,
        protected_artifact_hashes=hashes,python_extensions=len(inventory['artifacts']),
        protected_recovery_image_included=True,protected_recovery_shared_components=8,protected_recovery_supplemental_services=11,
        protected_recovery_compiled_modules=image_review['compiled_modules_loaded'],protected_recovery_image_bytes_reused=True,
        managed_authentication_modules=len(MANAGED),python_dotnet_bytes_reused_after_current_consistency_check=True,
        reused_bytes_are_not_a_new_test_run=True,complete_installed_packages=False,
        pending_requirements=PENDING,preserved=['public ABI/API and protocol fields','auditable contracts and SQL','operator/test/development source','third-party licenses'],
        all_source_aspects_obfuscated=False,all_release_surfaces_accepted=False,
        transformed_runtime_acceptance_for_this_bundle=False,registration_activated=False,
        release_approved=False,production_ready=False,live_signing_enabled=False,cloud_resources_modified=False)
    publish_report(output,report)
    return report


def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--require-complete',action='store_true')
    args=parser.parse_args()
    try:
        output=fresh_output(ROOT,args.output)
        review=load_review(ROOT)
        report=assemble(ROOT,output,review,subprocess.run)
        print(json.dumps({'candidate_created':True,'python_extensions':report['python_extensions'],
            'managed_modules':report['managed_authentication_modules'],'all_release_surfaces_accepted':False,'production_ready':False}))
        if args.require_complete:raise SystemExit('INCOMPLETE_PROJECT_HARDENING; candidate remains unapproved')
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile,RecursionError):
        raise SystemExit('PROJECT_HARDENING_FAILED; any staging remains unapproved; no deploy or signing') from None

if __name__=='__main__':main()
