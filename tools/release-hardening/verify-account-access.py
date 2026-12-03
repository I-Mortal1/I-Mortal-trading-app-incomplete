#!/usr/bin/env python3
"""Verify a pinned account-access candidate without executing it or granting access."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat

spec=importlib.util.spec_from_file_location('account_outputs',Path(__file__).with_name('project_outputs.py'))
outputs=importlib.util.module_from_spec(spec);spec.loader.exec_module(outputs)
MANIFEST='account-access-manifest.json'
MARKER='INCOMPLETE_DO_NOT_DEPLOY.txt'
DENIED=('new_services_integrated_into_production_host','complete_installed_packages',
        'browser_ui_runs_in_tee','python_full_identifier_obfuscation',
        'all_platform_identifier_obfuscation_accepted','tee_workload_and_channel_verified',
        'production_providers_enrolled','all_release_surfaces_accepted','release_approved',
        'production_ready','registration_activated','live_signing_enabled','cloud_resources_modified')


def read(path,limit):
    # An unlinked canonical tree is required. No content is executed or printed.
    if path.resolve()!=path:raise ValueError('LINKED_PATH_DENIED')
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>limit:
        raise ValueError('REGULAR_BOUNDED_FILE_REQUIRED')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
    with os.fdopen(fd,'rb') as stream:
        opened=os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1 or (opened.st_dev,opened.st_ino)!=(info.st_dev,info.st_ino):
            raise ValueError('FILE_REPLACED_BEFORE_READ')
        data=stream.read(limit+1)
    after=path.lstat()
    if len(data)>limit or (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
        raise ValueError('FILE_CHANGED_DURING_READ')
    return data


def document(data):
    def pairs(items):
        result={}
        for name,value in items:
            if name in result:raise ValueError('DUPLICATE_MANIFEST_FIELD')
            result[name]=value
        return result
    row=json.loads(data,object_pairs_hook=pairs,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('NONFINITE_MANIFEST_FIELD')))
    if type(row) is not dict:raise ValueError('MANIFEST_OBJECT_REQUIRED')
    return row


def verify(folder,expected):
    if type(expected) is not str or not outputs.HEX.fullmatch(expected):raise ValueError('EXTERNAL_MANIFEST_SHA256_REQUIRED')
    if not folder.is_absolute() or folder.resolve()!=folder:raise ValueError('CANONICAL_CANDIDATE_REQUIRED')
    raw=read(folder/MANIFEST,1024*1024)
    if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('PINNED_MANIFEST_CHANGED')
    row=document(raw)
    if row.get('scope')!='account-access-hardening-candidate-not-tee-or-release-approval':raise ValueError('CANDIDATE_SCOPE_REQUIRED')
    for flag in DENIED:
        if row.get(flag) is not False:raise ValueError('CANDIDATE_CANNOT_GRANT_AUTHORIZATION')
    for flag in ('all_selected_server_sources_omitted','production_host_refusal_tested',
                 'current_source_and_artifact_consistency_verified','device_owner_keys_must_remain_in_local_secure_hardware'):
        if row.get(flag) is not True:raise ValueError('CANDIDATE_CHECK_REQUIRED')
    files=row.get('files')
    if type(files) is not dict or not files or len(files)>10000:raise ValueError('BOUNDED_FILE_MAP_REQUIRED')
    for name,digest in files.items():
        outputs.relative_name(name)
        if name in (MANIFEST,MARKER):raise ValueError('RESERVED_MANIFEST_ENTRY')
        if type(digest) is not str or not outputs.HEX.fullmatch(digest):raise ValueError('FILE_DIGEST_REQUIRED')
        if outputs.private_or_source_artifact(name,allow_compiled=True):
            raise ValueError('SOURCE_OR_PRIVATE_FILE_DENIED')
    expected_files=set(files)|{MANIFEST,MARKER}
    outputs.closed_tree(folder,expected_files)
    if read(folder/MARKER,4096)!=b'Unapproved account-access candidates. Never deploy or release keys.\n':raise ValueError('UNAPPROVED_MARKER_REQUIRED')
    # Recheck the closed tree and manifest at the end. This does not seal a mutable
    # directory against later writes; deployment needs an immutable measured image.
    total=0
    for name,digest in files.items():
        total+=(folder/name).lstat().st_size
        if total>512*1024*1024:raise ValueError('CANDIDATE_TOTAL_SIZE_LIMIT')
        payload=read(folder/name,256*1024*1024)
        outputs.assert_public_content(name,payload)
        if hashlib.sha256(payload).hexdigest()!=digest:raise ValueError('CANDIDATE_FILE_CHANGED')
    outputs.closed_tree(folder,expected_files)
    if read(folder/MANIFEST,1024*1024)!=raw:raise ValueError('MANIFEST_CHANGED_DURING_CHECK')
    return dict(scope='pinned-candidate-integrity-only',manifest_sha256=expected,
                files_verified=len(files),candidate_integrity_verified=True,
                hardware_attestation_verified=False,workload_identity_verified=False,
                production_ready=False,registration_activated=False,live_signing_enabled=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate',type=Path,required=True)
    parser.add_argument('--manifest-sha256',required=True)
    parser.add_argument('--require-production',action='store_true')
    args=parser.parse_args()
    try:result=verify(args.candidate,args.manifest_sha256)
    except (ValueError,OSError,TypeError,KeyError):
        print('ACCOUNT_ACCESS_INTEGRITY_FAILED; no candidate executed or authorization granted.')
        return 1
    print(json.dumps(result))
    return 1 if args.require_production else 0

if __name__=='__main__':raise SystemExit(main())
