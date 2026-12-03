"""Package three verified candidate extensions only; never approve or publish."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile

ROOT=Path(__file__).resolve().parents[2]
NAMES={name+'.cpython-312-x86_64-linux-gnu.so' for name in ('provider_authority','provider_challenges','provider_pairs')}

def package(candidate,output):
    for path in (candidate,output):
        if not path.is_absolute() or path.resolve()!=path or not path.is_relative_to(ROOT/'artifacts'):
            raise ValueError('CANONICAL_WORKSPACE_ARTIFACT_REQUIRED')
    review=Path(str(output)+'.review.json')
    if output.exists() or review.exists():raise ValueError('FRESH_PACKAGE_REQUIRED')
    report_path=candidate/'verification.json';report_bytes=report_path.read_bytes();report=json.loads(report_bytes)
    if any(report.get(field) is not False for field in ('production_ready','credential_enrollment_enabled','live_signing_enabled')) or any(report.get(field) is not True for field in ('private_helpers_obfuscated','docstrings_removed','elf_inspection_passed','two_builds_identical')):
        raise ValueError('HARDENED_CANDIDATE_EVIDENCE_REQUIRED')
    if set(report['release_files'])!=NAMES:raise ValueError('EXACT_THREE_MODULE_PROFILE_REQUIRED')
    release=candidate/'release'
    if release.resolve()!=release or set(path.name for path in release.iterdir())!=NAMES:
        raise ValueError('UNEXPECTED_RELEASE_CONTENT')
    files={}
    for name,expected in report['release_files'].items():
        path=release/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1 or path.stat().st_size>8*1024**2:raise ValueError('REGULAR_BOUNDED_MODULE_REQUIRED')
        data=path.read_bytes()
        if hashlib.sha256(data).hexdigest()!=expected:raise ValueError('MODULE_HASH_MISMATCH')
        files[name]=data
    # Explicit allowlist, never glob/copy the evidence directory into a package.
    buffer=io.BytesIO()
    with tarfile.open(fileobj=buffer,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(files):
            info=tarfile.TarInfo(name);info.size=len(files[name]);info.mode=0o444;info.uid=info.gid=info.mtime=0
            archive.addfile(info,io.BytesIO(files[name]))
    data=buffer.getvalue()
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        members=archive.getmembers()
        if len(members)!=3 or {entry.name for entry in members}!=NAMES:raise ValueError('PACKAGE_ALLOWLIST_MISMATCH')
        for member in members:
            if not member.isfile() or member.mode!=0o444 or hashlib.sha256(archive.extractfile(member).read()).hexdigest()!=report['release_files'][member.name]:raise ValueError('PACKAGE_READBACK_MISMATCH')
    if report_path.read_bytes()!=report_bytes:raise ValueError('EVIDENCE_CHANGED')
    for name,expected in report['release_files'].items():
        if hashlib.sha256((release/name).read_bytes()).hexdigest()!=expected:raise ValueError('MODULE_CHANGED')
    with output.open('xb') as stream:stream.write(data)
    result=dict(scope='unsigned-three-module-candidate-package-not-runtime-release',package_sha256=hashlib.sha256(data).hexdigest(),
                candidate_report_sha256=hashlib.sha256(report_bytes).hexdigest(),files=report['release_files'],
                package_allowlist_readback_passed=True,maps_sources_tests_fixtures_excluded=True,
                complete_dependency_closure_packaged=False,publication_performed=False,distribution_approved=False,
                production_ready=False,credential_enrollment_enabled=False,live_signing_enabled=False,
                packager_source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    with review.open('x',encoding='utf-8') as stream:stream.write(json.dumps(result,indent=2)+'\n')
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--candidate',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    try:result=package(args.candidate.absolute(),args.output.absolute())
    except (OSError,ValueError,KeyError,TypeError):raise SystemExit('CANDIDATE_PACKAGING_DENIED; no publication or activation') from None
    print(json.dumps(result,indent=2))
