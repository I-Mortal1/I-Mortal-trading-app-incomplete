"""Closed-manifest public asset scan; reports paths/codes, never private values."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

root=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--candidate',type=Path,required=True)
parser.add_argument('--report',type=Path,required=True)
args=parser.parse_args();candidate=args.candidate.absolute();report=args.report.absolute()
if candidate.resolve()!=candidate or not candidate.is_relative_to(root/'artifacts') or report.exists() or report.parent.resolve()!=report.parent or not report.is_relative_to(root/'artifacts'):
    raise SystemExit('CANONICAL_CANDIDATE_AND_FRESH_PRIVATE_REPORT_REQUIRED')
spec=importlib.util.spec_from_file_location('public_outputs',root/'tools/release-hardening/project_outputs.py')
guard=importlib.util.module_from_spec(spec);spec.loader.exec_module(guard)
inventory=json.loads((candidate/'hardening-inventory.json').read_text())
web=candidate/'wwwroot';guard.closed_tree(web,set(inventory['files']))
findings=[];files={}
for name,sha in inventory['files'].items():
    guard.relative_name(name)
    if guard.private_or_source_artifact(name):raise SystemExit('PRIVATE_OR_SOURCE_ARTIFACT_IN_PUBLIC_TREE')
    path=web/name;data=path.read_bytes()
    if hashlib.sha256(data).hexdigest()!=sha:raise SystemExit('PUBLIC_ASSET_HASH_DRIFT')
    try:guard.assert_public_content(name,data)
    except ValueError as error:
        # Guard diagnostics are fixed codes; never record parser/provider text.
        code=str(error)
        if not code.isupper() or len(code)>96:code='PUBLIC_CONTENT_REVIEW_REQUIRED'
        findings.append(dict(path=name,code=code))
    files[name]=sha
result=dict(scope='closed-public-release-asset-known-pattern-scan',files_scanned=len(files),source_or_private_artifacts_rejected=True,
    hashes=files,findings=findings,recognized_patterns_passed=not findings,private_values_recorded=False,
    arbitrary_encoding_or_steganography_excluded=False,universal_secret_absence_proven=False,production_ready=False)
with report.open('x') as output:json.dump(result,output,indent=2)
print(json.dumps(dict(files_scanned=len(files),findings=len(findings),private_values_recorded=False)))
raise SystemExit(1 if findings else 0)
