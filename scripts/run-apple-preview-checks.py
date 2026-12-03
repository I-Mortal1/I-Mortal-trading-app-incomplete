"""Verify a pinned private handoff; optionally build unsigned previews on a Mac.

Never installs/runs the app, signs, enrolls credentials or uploads to Apple.
Verify the archive SHA-256 independently before extracting/running this tool.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys
import tempfile

MAX_FILE = 8*1024*1024


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('DUPLICATE_FIELD')
        result[key] = value
    return result


def document(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('NONFINITE_JSON')))


def digest(path, limit=MAX_FILE):
    path = Path(path).absolute()
    if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError('REGULAR_UNALIASED_INPUT_REQUIRED')
    before = path.stat()
    if not 0 <= before.st_size <= limit:
        raise ValueError('BOUNDED_INPUT_REQUIRED')
    total, h = 0, hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_CLOEXEC', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb', buffering=0) as stream:
        opened = os.fstat(stream.fileno())
        common = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns)
        if common(opened) != common(before) or os.name != 'nt' and opened.st_ctime_ns != before.st_ctime_ns:
            raise ValueError('INPUT_CHANGED_AT_OPEN')
        while block := stream.read(min(65536, limit-total+1)):
            total += len(block)
            if total > limit:
                raise ValueError('INPUT_GREW')
            h.update(block)
        finished = os.fstat(stream.fileno())
        if common(finished) != common(opened) or finished.st_ctime_ns != opened.st_ctime_ns:
            raise ValueError('OPEN_INPUT_CHANGED')
    after = path.stat()
    if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            or total != before.st_size or path.resolve(strict=True) != path):
        raise ValueError('INPUT_CHANGED')
    return h.hexdigest()


def verify(root, expected):
    root = Path(root).absolute()
    if root.resolve(strict=True) != root or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('EXTERNAL_MANIFEST_PIN_REQUIRED')
    manifest = root/'handoff-manifest.json'
    if digest(manifest, 2*1024*1024) != expected:
        raise ValueError('MANIFEST_PIN_MISMATCH')
    with manifest.open('rb') as stream:
        raw = stream.read(2*1024*1024+1)
    if len(raw) > 2*1024*1024 or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('MANIFEST_CHANGED')
    value = document(raw)
    if (not isinstance(value, dict) or set(value) != {'protocol', 'files', 'production_ready', 'live_signing_enabled'}
            or value['protocol'] != 'imortal-private-apple-preview-handoff-v1'
            or value['production_ready'] is not False or value['live_signing_enabled'] is not False):
        raise ValueError('OFFLINE_PREVIEW_MANIFEST_REQUIRED')
    files = value['files']
    if not isinstance(files, dict) or not 5 <= len(files) <= 5000:
        raise ValueError('CLOSED_FILE_INVENTORY_REQUIRED')
    found = set()
    for path in root.rglob('*'):
        if path.is_symlink():
            raise ValueError('LINKED_INPUT_DENIED')
        if path.is_file():
            found.add(path.relative_to(root).as_posix())
    if found != set(files) | {'handoff-manifest.json'}:
        raise ValueError('EXTRA_OR_MISSING_HANDOFF_FILE')
    total = 0
    for name, row in files.items():
        if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.@/-]+', name)
                or str(PurePosixPath(name)) != name or PurePosixPath(name).is_absolute()
                or '..' in PurePosixPath(name).parts
                or not isinstance(row, dict) or set(row) != {'size', 'sha256'}
                or type(row['size']) is not int or not 0 <= row['size'] <= MAX_FILE
                or not isinstance(row['sha256'], str) or not re.fullmatch('[0-9a-f]{64}', row['sha256'])):
            raise ValueError('CLOSED_FILE_RECORD_REQUIRED')
        total += row['size']
        if total > 64*1024*1024:
            raise ValueError('TOTAL_HANDOFF_SIZE_EXCEEDED')
        path = root/name
        if digest(path) != row['sha256'] or path.stat().st_size != row['size']:
            raise ValueError('HANDOFF_FILE_MISMATCH')
    required = {'tools/run-apple-preview-checks.py', 'tools/check-apple-preview-distribution.py',
                'project/I-MortalWalletPreview.xcodeproj/project.pbxproj', 'release-boundary.json', 'README.txt'}
    if not required <= set(files):
        raise ValueError('REQUIRED_HANDOFF_FILE_MISSING')
    text = (root/'project/I-MortalWalletPreview.xcodeproj/project.pbxproj').read_text()
    if any(v in text for v in ('PBXShellScriptBuildPhase', 'shellScript', 'XCRemoteSwiftPackageReference')):
        raise ValueError('EXECUTABLE_BUILD_HOOK_OR_REMOTE_PACKAGE_DENIED')
    return value


def effective_settings(value, target, policy):
    if not isinstance(value, list):
        raise ValueError('XCODE_SETTINGS_REQUIRED')
    rows = [r for r in value if isinstance(r, dict) and r.get('target') == target]
    if len(rows) != 1 or not isinstance(rows[0].get('buildSettings'), dict):
        raise ValueError('EXACT_XCODE_TARGET_REQUIRED')
    settings = rows[0]['buildSettings']
    expected = dict(policy, CODE_SIGNING_ALLOWED='NO', CODE_SIGNING_REQUIRED='NO', CODE_SIGN_IDENTITY='')
    if any(settings.get(k, '' if k == 'CODE_SIGN_IDENTITY' else None) != v for k, v in expected.items()):
        raise ValueError('EFFECTIVE_RELEASE_SETTINGS_MISMATCH')


def build(root, output, pin):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    verify(root, pin)
    if platform.system() != 'Darwin':
        raise ValueError('MAC_WITH_XCODE_REQUIRED')
    output = Path(output).absolute()
    if output.exists() or output.parent.resolve() != output.parent or output.is_relative_to(root):
        raise ValueError('FRESH_OUTPUT_OUTSIDE_HANDOFF_REQUIRED')
    output.mkdir(mode=0o700)
    environment = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(Path.home()),
                   'LANG': 'en_US.UTF-8', 'LC_ALL': 'en_US.UTF-8'}
    def run(args, name, timeout=60):
        # No shell, password/account commands, inherited API keys or log streaming.
        log = output/(name+'.log')
        with log.open('xb') as stream:
            subprocess.run(args, env=environment, stdout=stream, stderr=subprocess.STDOUT,
                           timeout=timeout, check=True)
        if log.stat().st_size > 8*1024*1024:
            raise ValueError('DIAGNOSTIC_LOG_TOO_LARGE')
        return log
    checker = root/'tools/check-apple-preview-distribution.py'
    spec = importlib.util.spec_from_file_location('verified_distribution', checker)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.check(root/'project')
    run(['/usr/bin/xcodebuild', '-version'], 'xcode-version')
    rows = {}
    with tempfile.TemporaryDirectory(prefix='imortal-unsigned-preview-') as temp:
        work = Path(temp)/'project'
        shutil.copytree(root/'project', work)
        manifest = verify(root, pin)
        expected_project = {n[len('project/'):]: row for n, row in manifest['files'].items() if n.startswith('project/')}
        actual_project = {p.relative_to(work).as_posix() for p in work.rglob('*') if p.is_file()}
        if actual_project != set(expected_project) or any(digest(work/n) != row['sha256'] for n, row in expected_project.items()):
            raise ValueError('STAGED_PROJECT_MISMATCH')
        for target_platform, sdk in (('iOS', 'iphoneos'), ('macOS', 'macosx')):
            target = 'I-MortalWalletPreview ('+target_platform+')'
            command = ['/usr/bin/xcodebuild', '-project', str(work/'I-MortalWalletPreview.xcodeproj'),
                       '-scheme', target, '-configuration', 'Release', '-sdk', sdk,
                       '-destination', 'generic/platform='+target_platform,
                       '-derivedDataPath', str(Path(temp)/('derived-'+sdk)),
                       '-disableAutomaticPackageResolution', '-skipPackageUpdates',
                       'CODE_SIGNING_ALLOWED=NO', 'CODE_SIGNING_REQUIRED=NO', 'CODE_SIGN_IDENTITY=']
            settings = run(command+['-showBuildSettings', '-json'], sdk+'-settings')
            effective_settings(document(settings.read_bytes()), target, module.RELEASE_POLICY)
            archive = output/(sdk+'.xcarchive')
            run(command+['archive', '-archivePath', str(archive)], sdk+'-archive', 600)
            app = archive/'Products/Applications/I-MortalWalletPreview.app'
            binary = app/('Contents/MacOS/I-MortalWalletPreview' if sdk == 'macosx' else 'I-MortalWalletPreview')
            if not binary.is_file():
                raise ValueError('ARCHIVED_MACH_O_REQUIRED')
            headers = run(['/usr/bin/otool', '-l', str(binary)], sdk+'-mach-o')
            if '__DWARF' in headers.read_text():
                raise ValueError('DISTRIBUTED_DWARF_SEGMENT_DENIED')
            rows[target_platform] = {'unsigned_archive_built': True, 'effective_release_settings_verified': True,
                                     'dwarf_segment_absent': True}
    verify(root, pin)
    result = {'scope': 'unsigned-apple-preview-software-checks-not-release-or-device-acceptance',
              'manifest_sha256': pin, 'platforms': rows, 'production_ready': False,
              'live_signing_enabled': False, 'signing_performed': False,
              'app_installed_or_launched': False, 'physical_device_acceptance': False}
    (output/'verification.json').write_text(json.dumps(result, indent=2)+'\n')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest-sha256', required=True)
    p.add_argument('--output', type=Path, help='Fresh diagnostic output outside the handoff; enables unsigned Mac builds')
    args = p.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        value = verify(root, args.manifest_sha256)
        result = ({'scope': 'handoff-integrity-only', 'verified_files': len(value['files']), 'production_ready': False}
                  if args.output is None else build(root, args.output, args.manifest_sha256))
        print(json.dumps(result))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        raise SystemExit('APPLE_PREVIEW_CHECKS_NOT_ACCEPTED; no activation or upload performed') from None


if __name__ == '__main__':
    main()
