"""Fixed operator-only guard-probe publication; never executes or approves code."""
import hashlib,importlib.util,os
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
TOOL=ROOT/'tools/release-hardening/native_key_custody.py'
spec=importlib.util.spec_from_file_location('probe_native_custody',TOOL)
native=importlib.util.module_from_spec(spec);spec.loader.exec_module(native)

def inspect_probe(raw,expected):
    if type(raw) is not bytes or len(raw)<64 or raw[:6]!=b'\x7fELF\x02\x01' or int.from_bytes(raw[16:18],'little') not in (2,3) or hashlib.sha256(raw).hexdigest()!=expected:
        raise ValueError('EXACT_REPRODUCIBLE_ELF_PROBE_REQUIRED')
    report=native.inspect_bytes(raw)
    if report.get('no_known_forbidden_symbols') is not True or report.get('artifact_sha256')!=expected:
        raise ValueError('NATIVE_PROBE_CUSTODY_REJECTED')
    return report

def publish_probe(output,raw,expected):
    report=inspect_probe(raw,expected)
    if output.resolve()!=output or not output.is_dir():raise ValueError('CANONICAL_PROBE_OUTPUT_REQUIRED')
    target=output/'native-process-guard-probe'
    with target.open('xb') as stream:stream.write(raw)
    os.chmod(target,0o500)
    if target.resolve()!=target or target.stat().st_nlink!=1 or hashlib.sha256(target.read_bytes()).hexdigest()!=expected:
        raise ValueError('PUBLISHED_PROBE_BYTES_CHANGED')
    return report
