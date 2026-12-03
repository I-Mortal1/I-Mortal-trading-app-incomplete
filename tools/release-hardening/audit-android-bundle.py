"""I_Mortal bounded single AAB audit; never signs, extracts or installs it."""
import argparse,hashlib,importlib.util,json
from pathlib import Path

def load(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
archive=load('I_Mortal_aab_archive','android_archive.py')
snapshot=load('I_Mortal_aab_snapshot','audit-android-build-output.py')

def audit(bundle,report):
    bundle,report=Path(bundle).absolute(),Path(report).absolute()
    snapshot.require_public_path(bundle)
    snapshot.require_public_path(report)
    snapshot.require_unlinked_path(bundle)
    snapshot.require_unlinked_path(report)
    if (bundle.resolve()!=bundle or report.resolve()!=report or bundle.suffix.lower()!='.aab'
            or bundle==report or report.exists()or not report.parent.is_dir()):
        raise ValueError('FRESH_CANONICAL_AAB_REPORT_REQUIRED')
    report_parent=snapshot.report_directory_identity(report)
    raw=snapshot.read_apk(bundle) # Same bounded portable regular-file snapshot.
    result=archive.inspect_aab(raw)
    # Bind completion to the still-identical input; trusted immutable publisher
    # ownership remains required because this is not an atomic filesystem lock.
    if snapshot.read_apk(bundle)!=raw:raise ValueError('AAB_OUTPUT_CHANGED')
    snapshot.write_json_report(report,result,expected_parent=report_parent)
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle',type=Path,required=True);parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    try:
        result=audit(args.bundle,args.report)
        print(json.dumps({'aab_sha256':result['aab_sha256'],'files_checked':result['files_checked'],
            'archive_content_checks_passed':True,'production_ready':False}))
    except Exception:raise SystemExit('I_Mortal_ANDROID_BUNDLE_CONTENT_AUDIT_FAILED')from None
