"""Package a verified private preview for unsigned Mac diagnostics; no transfer."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import stat
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('preview_checks', ROOT/'scripts/run-apple-preview-checks.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)


def load(path):
    checks.digest(path, 2*1024*1024)
    with path.open('rb') as stream:
        raw = stream.read(2*1024*1024+1)
    if len(raw) > 2*1024*1024:
        raise ValueError('BOUNDED_REVIEW_REQUIRED')
    return checks.document(raw)


def prepare(review_path, output):
    review_path, output = Path(review_path).absolute(), Path(output).absolute()
    if (review_path.resolve(strict=True) != review_path or not review_path.is_relative_to(ROOT/'artifacts')
            or output.parent.resolve() != output.parent or not output.is_relative_to(ROOT/'artifacts')
            or output.exists() or output.with_suffix('.zip').exists()):
        raise ValueError('FRESH_WORKSPACE_HANDOFF_REQUIRED')
    review = load(review_path)
    if (review.get('scope') != 'local-apple-parity-and-obfuscated-preview-review-not-device-acceptance'
            or review.get('production_ready') is not False or review.get('live_signing_enabled') is not False):
        raise ValueError('OFFLINE_PREVIEW_REVIEW_REQUIRED')
    manifest_path = review_path.parent/'candidate-manifest.json'
    if checks.digest(manifest_path, 2*1024*1024) != review['evidence_sha256']['candidate-manifest.json']:
        raise ValueError('SOURCE_MANIFEST_CHANGED')
    for name, pin in review['source_sha256'].items():
        if checks.digest(ROOT/name) != pin:
            raise ValueError('REVIEWED_SOURCE_CHANGED')
    candidate = ROOT/review['candidate']
    if candidate.resolve(strict=True) != candidate or not candidate.is_relative_to(ROOT/'artifacts'):
        raise ValueError('PRIVATE_CANDIDATE_REQUIRED')
    files = load(manifest_path)['files']
    actual = {}
    for path in candidate.rglob('*'):
        if path.is_symlink():
            raise ValueError('LINKED_CANDIDATE_DENIED')
        if path.is_file():
            actual[path.relative_to(candidate).as_posix()] = path
    if set(actual) != set(files) or len(actual) != review['candidate_file_count']:
        raise ValueError('SOURCE_INVENTORY_CHANGED')
    for name, path in actual.items():
        if checks.digest(path) != files[name]['sha256'] or path.stat().st_size != files[name]['size']:
            raise ValueError('SOURCE_FILE_CHANGED')
    output.mkdir(mode=0o700)
    shutil.copytree(candidate, output/'project')
    copied = {p.relative_to(output/'project').as_posix(): p for p in (output/'project').rglob('*') if p.is_file()}
    if set(copied) != set(files) or any(checks.digest(p) != files[n]['sha256'] for n, p in copied.items()):
        raise ValueError('COPIED_PROJECT_MISMATCH')
    (output/'tools').mkdir(mode=0o700)
    for name in ('run-apple-preview-checks.py', 'check-apple-preview-distribution.py'):
        shutil.copyfile(ROOT/'scripts'/name, output/'tools'/name)
    (output/'README.txt').write_text(
        'Private offline I-MortalWallet preview, not a production wallet.\n'
        'First verify the ZIP SHA-256 from the separate transfer instructions.\n'
        'Extract into a private directory. Keep readable Swift build inputs private.\n'
        'Use the separate manifest SHA-256 when running tools/run-apple-preview-checks.py.\n'
        'Without --output it verifies integrity only; --output requests unsigned Mac diagnostics.\n'
        'No app installation, app launch, account login, signing, credentials or uploads.\n'
        'No trading model or strategy is included.\n', encoding='utf-8')
    (output/'release-boundary.json').write_text(json.dumps({
        'scope': 'offline-preview-unsigned-diagnostics-only', 'source_review_sha256': checks.digest(review_path),
        'obfuscated_javascript_count': review['obfuscated_javascript_count'],
        'source_maps_included': False, 'full_swift_identifier_obfuscation': False,
        'production_ready': False, 'live_signing_enabled': False,
        'private_swift_build_inputs_included': True, 'model_included': False,
        'credentials_included': False}, indent=2)+'\n')
    payload = {p.relative_to(output).as_posix(): {'size': p.stat().st_size, 'sha256': checks.digest(p)}
               for p in sorted(output.rglob('*')) if p.is_file()}
    manifest = {'protocol': 'imortal-private-apple-preview-handoff-v1', 'files': payload,
                'production_ready': False, 'live_signing_enabled': False}
    manifest_path = output/'handoff-manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True)+'\n')
    manifest_pin = checks.digest(manifest_path, 2*1024*1024)
    checks.verify(output, manifest_pin)
    archive = output.with_suffix('.zip')
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zipped:
        for p in sorted(output.rglob('*')):
            if not p.is_file():
                continue
            name = p.relative_to(output).as_posix()
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zipped.writestr(info, p.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    archive_pin = checks.digest(archive, 64*1024*1024)
    with zipfile.ZipFile(archive) as zipped:
        if len(zipped.infolist()) != len(payload)+1 or zipped.testzip() is not None:
            raise ValueError('ARCHIVE_INTEGRITY_FAILED')
        for name, row in payload.items():
            if hashlib.sha256(zipped.read(name)).hexdigest() != row['sha256']:
                raise ValueError('ARCHIVED_PAYLOAD_CHANGED')
    checks.verify(output, manifest_pin)
    instructions = output.parent/(output.name+'-TRANSFER.txt')
    with instructions.open('x', encoding='utf-8') as text:
        text.write('Verify the archive before extraction or script execution.\n'
                   'ZIP: '+archive.name+'\nSHA-256: '+archive_pin+'\n'
                   'Manifest SHA-256: '+manifest_pin+'\n\n'
                   'On the Mac, inside a private extracted handoff directory:\n'
                   'python3 -I -B tools/run-apple-preview-checks.py --manifest-sha256 '+manifest_pin+'\n'
                   'For unsigned iOS/macOS archive checks, add --output with a fresh absolute directory outside the handoff.\n'
                   'No old supervisor script, password storage, key export, app installation or upload is needed.\n')
    return {'scope': 'verified-private-apple-handoff-not-transfer-or-build', 'files_verified': len(payload),
            'archive': archive.relative_to(ROOT).as_posix(), 'archive_sha256': archive_pin,
            'manifest_sha256': manifest_pin, 'archive_entries': len(payload)+1,
            'transferred': False, 'xcode_checks_run': False, 'production_ready': False, 'live_signing_enabled': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--review', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = prepare(args.review, args.output)
        (args.output.parent/(args.output.name+'-verification.json')).write_text(json.dumps(result, indent=2)+'\n')
        print(json.dumps(result))
    except (OSError, ValueError, TypeError, KeyError):
        raise SystemExit('APPLE_HANDOFF_NOT_ACCEPTED; no transfer or build attempted') from None
