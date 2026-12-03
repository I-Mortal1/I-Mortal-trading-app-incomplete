"""Read-only scan of reachable retired-publication blobs; never records values."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repository',type=Path,required=True)
parser.add_argument('--report',type=Path,required=True)
args=parser.parse_args();repository=args.repository.resolve(strict=True)
root=Path(__file__).resolve().parents[1];report=args.report.absolute()
if report.exists() or report.parent.resolve()!=report.parent or not report.is_relative_to(root/'artifacts'):
    raise SystemExit('FRESH_PRIVATE_REPORT_REQUIRED')
spec=importlib.util.spec_from_file_location('source_audit',root/'tools/release-hardening/audit-source-material.py')
scanner=importlib.util.module_from_spec(spec);spec.loader.exec_module(scanner)
def git(*arguments):
    result=subprocess.run(['/usr/bin/git','-C',str(repository),*arguments],capture_output=True,timeout=30)
    if result.returncode:raise RuntimeError('HISTORY_READER_FAILED')
    return result.stdout
objects=git('rev-list','--objects','--all').decode().splitlines()
findings=[];gaps=[];hashes={};total=0
for line in objects:
    sha,_,path=line.partition(' ')
    if not re.fullmatch(r'[0-9a-f]{40,64}',sha):raise SystemExit('INVALID_OBJECT_IDENTIFIER')
    if git('cat-file','-t',sha).strip()!=b'blob':continue
    size=int(git('cat-file','-s',sha))
    if size>8*1024*1024 or total+size>128*1024*1024 or len(hashes)>=5000:
        gaps.append(dict(object_id=sha,path=path,code='BOUNDED_HISTORY_SCAN_LIMIT'));continue
    data=git('cat-file','blob',sha)
    if len(data)!=size:raise SystemExit('HISTORY_OBJECT_SIZE_CHANGED')
    total+=size;hashes[sha]=hashlib.sha256(data).hexdigest()
    findings.extend(dict(object_id=sha,path=path,code=code) for code in scanner.inspect(data))
result=dict(scope='reachable-cloned-security-publication-blobs-only',blobs_scanned=len(hashes),bytes_scanned=total,
    object_sha256=hashes,findings=findings,coverage_gaps=gaps,private_values_recorded=False,
    unreachable_deleted_objects_covered=False,downloaded_third_party_copies_covered=False,
    universal_secret_absence_proven=False,production_ready=False)
with report.open('x') as output:json.dump(result,output,indent=2)
print(json.dumps(dict(blobs_scanned=len(hashes),findings=len(findings),gaps=len(gaps),private_values_recorded=False)))
