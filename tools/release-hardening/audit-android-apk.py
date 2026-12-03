#!/usr/bin/env python3
"""I_Mortal pinned APK audit; never extract, sign, install or deploy it."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

def load(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
reader=load('I_Mortal_apk_snapshot','audit-android-build-output.py')
scanner=load('I_Mortal_apk_archive','android_archive.py')

def audit(apk,expected_sha256,report_path):
    """I_Mortal pinned operator audit; no signing or app/model file-read port."""
    apk,report_path=Path(apk).absolute(),Path(report_path).absolute()
    if type(expected_sha256)is not str or not re.fullmatch('[a-f0-9]{64}',expected_sha256):raise ValueError('APK_HASH_REQUIRED')
    reader.require_public_path(apk)
    reader.require_public_path(report_path)
    reader.require_unlinked_path(apk)
    reader.require_unlinked_path(report_path)
    if apk!=apk.resolve()or report_path!=report_path.resolve():raise ValueError('CANONICAL_PATHS_REQUIRED')
    if report_path.exists():raise ValueError('FRESH_REPORT_REQUIRED')
    report_parent=reader.report_directory_identity(report_path)
    raw=reader.read_apk(apk)
    if hashlib.sha256(raw).hexdigest()!=expected_sha256:raise ValueError('APK_HASH_MISMATCH')
    report=scanner.inspect_apk(raw)
    report['scanner_sha256']=hashlib.sha256(Path(__file__).with_name('android_archive.py').read_bytes()).hexdigest()
    if hashlib.sha256(reader.read_apk(apk)).hexdigest()!=expected_sha256:raise ValueError('APK_INPUT_CHANGED')
    reader.write_json_report(report_path,report,expected_parent=report_parent)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apk',type=Path,required=True)
    parser.add_argument('--expected-sha256',required=True)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    report=audit(args.apk,args.expected_sha256,args.report)
    print(json.dumps({'files_checked':report['files_checked'],'archive_content_checks_passed':True,'production_ready':False}))

if __name__=='__main__':
    try:main()
    except ValueError as error:raise SystemExit(str(error)) from None
    except Exception:raise SystemExit('APK_CONTENT_INSPECTION_FAILED') from None
