"""Operator-only native artifact review. No keys, signing, admission or fallback.

Known-symbol rejection is negative evidence only; stripped/indirect/custom code
still requires provenance, complete dependency review and hardware acceptance.
"""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile

FORBIDDEN = {
    'RAW_PRIVATE_EXPORT_API': frozenset(('EVP_PKEY_get_raw_private_key',
        'EVP_PKEY_get_priv_key', 'i2d_PrivateKey', 'i2d_PrivateKey_bio',
        'PEM_write_PrivateKey', 'PEM_write_bio_PrivateKey',
        'PEM_write_bio_PrivateKey_traditional')),
    'RAW_PRIVATE_IMPORT_API': frozenset(('EVP_PKEY_new_raw_private_key',
        'EVP_PKEY_new_raw_private_key_ex', 'd2i_PrivateKey', 'd2i_AutoPrivateKey',
        'PEM_read_PrivateKey', 'PEM_read_bio_PrivateKey')),
    'SOFTWARE_KEY_GENERATION_API': frozenset(('EVP_PKEY_keygen',
        'EVP_PKEY_keygen_init', 'EVP_PKEY_generate', 'EVP_PKEY_Q_keygen',
        'EC_KEY_generate_key', 'RSA_generate_key_ex', 'RSA_generate_multi_prime_key')),
}
LIMIT = 128*1024*1024


def inspect_bytes(raw):
    if os.name != 'posix' or type(raw) is not bytes or not 1 <= len(raw) <= LIMIT:
        raise ValueError('NATIVE_CUSTODY_ARTIFACT_REQUIRED')
    if not raw.startswith((b'\x7fELF', b'!<arch>\n')):
        raise ValueError('ELF_OR_REGULAR_ARCHIVE_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='imortal-native-custody-') as directory:
        path = Path(directory)/'artifact'; path.write_bytes(raw); path.chmod(0o400)
        result = subprocess.run(['/usr/bin/nm', '-A', str(path)],
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
            capture_output=True, timeout=30, check=False)
        symbol_table='regular'
        # Stripped shared ELF libraries retain their dynamic imports/exports.
        # Inspect those exact final bytes; this is never whole-code acceptance.
        no_symbols=(not result.returncode and not result.stdout and result.stderr
                    and all(line.endswith(b': no symbols') for line in result.stderr.splitlines()))
        if no_symbols and raw.startswith(b'\x7fELF') and len(raw)>=20 and raw[4:6]==b'\x02\x01' and int.from_bytes(raw[16:18],'little') in (2,3):
            result=subprocess.run(['/usr/bin/nm','-D','-A',str(path)],
                env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},capture_output=True,
                timeout=30,check=False)
            symbol_table='dynamic-only'
    if result.returncode or result.stderr or not result.stdout or len(result.stdout) > 16*1024*1024:
        raise ValueError('COMPLETE_NATIVE_SYMBOL_INSPECTION_REQUIRED')
    symbols = {line.rsplit(None, 1)[-1].split(b'@', 1)[0].decode('ascii')
               for line in result.stdout.splitlines() if line.strip()}
    violations = sorted(code for code, names in FORBIDDEN.items() if symbols & names)
    return dict(scope='known-native-private-key-api-rejection-not-hardware-acceptance',
        artifact_sha256=hashlib.sha256(raw).hexdigest(), artifact_bytes=len(raw),
        symbol_table=symbol_table,
        violations=violations, no_known_forbidden_symbols=not violations,
        stripped_or_indirect_code_accepted=False, hardware_non_exportability_proven=False,
        complete_dependency_closure_accepted=False, production_ready=False,
        live_signing_enabled=False)


def audit(path):
    # Read a stable regular file; nm sees only the detached bounded snapshot.
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 1 <= before.st_size <= LIMIT:
            raise ValueError('BOUNDED_REGULAR_NATIVE_ARTIFACT_REQUIRED')
        with os.fdopen(os.dup(fd), 'rb') as stream: raw = stream.read(LIMIT+1)
        after = os.fstat(fd)
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns) != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or len(raw) != before.st_size:
            raise ValueError('NATIVE_ARTIFACT_CHANGED')
    finally:
        os.close(fd)
    return inspect_bytes(raw)


if __name__ == '__main__':
    import argparse
    import json
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    try:
        report=audit(args.artifact)
        with args.report.open('x') as stream:json.dump(report,stream,indent=2)
    except Exception:
        raise SystemExit('NATIVE_CUSTODY_INSPECTION_DENIED') from None
    print(json.dumps(report))
    raise SystemExit(1 if report['violations'] else 0)
