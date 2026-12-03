"""Fixed operator packaging policy; no provider enrollment or signing API."""
import hashlib,importlib.util
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('admission_native_custody',ROOT/'tools/release-hardening/native_key_custody.py')
native=importlib.util.module_from_spec(spec);spec.loader.exec_module(native)
MODULES=frozenset(('provider_authority','provider_challenges','provider_pairs'))

def inspect_module(raw):
    report=native.inspect_bytes(raw)
    if report.get('no_known_forbidden_symbols') is not True or report.get('artifact_sha256')!=hashlib.sha256(raw).hexdigest():
        raise ValueError('ADMISSION_NATIVE_CUSTODY_REJECTED')
    return report

def publish(directory,artifacts):
    if (type(artifacts) is not dict or len(artifacts)!=3
            or any(type(name) is not str or Path(name).name!=name or not name.endswith('.so') or type(raw) is not bytes for name,raw in artifacts.items())
            or {name.split('.')[0] for name in artifacts}!=MODULES):
        raise ValueError('EXACT_THREE_ADMISSION_EXTENSIONS_REQUIRED')
    reports={name:inspect_module(raw) for name,raw in artifacts.items()}
    directory.mkdir(mode=0o700)
    for name,raw in artifacts.items():(directory/name).write_bytes(raw)
    if {path.name for path in directory.iterdir()}!=set(artifacts):raise ValueError('UNEXPECTED_ADMISSION_PACKAGE_MEMBER')
    for name,report in reports.items():
        path=directory/name
        if path.resolve()!=path or path.stat().st_nlink!=1 or hashlib.sha256(path.read_bytes()).hexdigest()!=report['artifact_sha256']:
            raise ValueError('ADMISSION_PACKAGE_BYTES_CHANGED')
    return reports
