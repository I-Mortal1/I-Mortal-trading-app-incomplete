"""I_Mortal fresh public mail evidence sealing; never selects or approves a release."""
import argparse,hashlib,importlib.util,json
from pathlib import Path,PurePosixPath

spec=importlib.util.spec_from_file_location('mail_report_public',Path(__file__).resolve().parents[1]/'deployment/registration-core/activation/check-mail-readiness.py')
public=importlib.util.module_from_spec(spec);spec.loader.exec_module(public)
guard_spec=importlib.util.spec_from_file_location('mail_report_content',Path(__file__).with_name('release-hardening')/'private_material.py')
guard=importlib.util.module_from_spec(guard_spec);guard_spec.loader.exec_module(guard)

def finalize(root,draft,output):
    root=Path(root).resolve(strict=True)
    # Both names must be canonical bounded relative public paths.
    raw=public.public_file(root,draft,1024*1024)
    guard.assert_public_content('verification.json',raw)
    report=public.object_bytes(raw)
    if (type(output) is not str or not output or '\\' in output or ':' in output
            or len(output)>1024 or PurePosixPath(output).is_absolute()
            or any(p in ('','.','..') for p in output.split('/'))):
        raise ValueError('CANONICAL_FRESH_REPORT_PATH_REQUIRED')
    destination=root/output
    if destination.parent.resolve()!=destination.parent or destination.parent!= (root/PurePosixPath(draft).parent):
        raise ValueError('REPORT_AND_TESTS_MUST_SHARE_EXISTING_UNLINKED_DIRECTORY')
    if destination.exists() or destination.is_symlink():raise FileExistsError('FRESH_REPORT_REQUIRED')
    for flag in ('production_ready','live_signing_enabled','hardware_attestation_verified'):
        if report.get(flag) is not False:raise ValueError('SOFTWARE_ONLY_REPORT_REQUIRED')
    for flag in ('release_approved','registration_activated','recovery_activated'):
        if flag in report and report[flag] is not False:raise ValueError('SOFTWARE_ONLY_REPORT_REQUIRED')
    base=PurePosixPath(draft).parent.as_posix()
    report['software_test_evidence_sha256']={name:hashlib.sha256(public.public_file(root,base+'/'+name,1024*1024)).hexdigest()
        for name in public.selected_test_names(report)}
    public.pinned_test_results(root,base,report)
    sealed=(json.dumps(report,indent=2,allow_nan=False)+'\n').encode('utf-8')
    public.object_bytes(sealed)
    guard.assert_public_content('verification.json',sealed)
    public.pinned_test_results(root,base,report)
    if public.public_file(root,draft,1024*1024)!=raw:
        raise ValueError('MAIL_REPORT_DRAFT_CHANGED')
    if destination.parent.resolve(strict=True)!=destination.parent:
        raise ValueError('REPORT_AND_TESTS_MUST_SHARE_EXISTING_UNLINKED_DIRECTORY')
    with destination.open('xb') as stream:stream.write(sealed)
    return {'report_created':True,'production_ready':False,'live_signing_enabled':False,'release_approved':False}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True);parser.add_argument('--draft',required=True);parser.add_argument('--output',required=True)
    args=parser.parse_args()
    try:print(json.dumps(finalize(args.root,args.draft,args.output)))
    except Exception:raise SystemExit('FRESH_MAIL_REPORT_SEALING_FAILED') from None
