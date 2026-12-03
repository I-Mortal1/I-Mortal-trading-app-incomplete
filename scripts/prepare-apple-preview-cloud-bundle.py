"""Package a fresh transformed offline preview for the existing Apple workflow.

Only the native preview shell and closed transformed web inventory are copied.
No source model, accounts, credentials, signing or cloud activation is accessed.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import stat
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_artifact(path):
    path = Path(path).absolute()
    if path.resolve() != path or not path.is_relative_to(ROOT / 'artifacts'):
        raise ValueError('CANONICAL_ARTIFACT_PATH_REQUIRED')
    return path


def prepare(base, resources, output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    base, resources, output = map(canonical_artifact, (base, resources, output))
    if output.exists():
        raise ValueError('FRESH_OUTPUT_REQUIRED')
    inventory = json.loads((resources.parent / 'hardening-inventory.json').read_text())['files']
    inputs = {p.name: p for p in resources.iterdir()}
    if set(inputs) != set(inventory) or not 1 <= len(inputs) <= 5000:
        raise ValueError('CLOSED_HARDENED_INVENTORY_REQUIRED')
    for name, path in inputs.items():
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024 or sha(path.read_bytes()) != inventory[name]:
            raise ValueError('HARDENED_RESOURCE_MISMATCH')
    if sum(p.stat().st_size for p in inputs.values()) > 64 * 1024 * 1024:
        raise ValueError('EXPANDED_BUNDLE_SIZE_DENIED')
    output.mkdir()
    for name in ('IMortalWalletApp.swift', 'Info-iOS.plist', 'Info-macOS.plist', 'WalletPreview-macOS.entitlements', 'Assets.xcassets', 'I-MortalWalletPreview.xcodeproj'):
        source = base / name
        if source.is_symlink() or source.is_dir() and any(p.is_symlink() for p in source.rglob('*')):
            raise ValueError('LINKED_NATIVE_INPUT_DENIED')
        if source.is_dir():
            shutil.copytree(source, output / name)
        else:
            shutil.copyfile(source, output / name)
    project = (output / 'I-MortalWalletPreview.xcodeproj/project.pbxproj').read_text()
    if project.count('baseConfigurationReference = F1EA00000000000000000001;') != 4:
        raise ValueError('FOUR_VERIFIED_RESOURCE_CONFIGURATIONS_REQUIRED')
    shutil.copytree(resources, output / 'WalletPreview')
    files = {name: {'size': p.stat().st_size, 'sha256': inventory[name]} for name, p in sorted(inputs.items())}
    archive = output.parent / (output.name + '-resources.zip')
    if archive.exists():
        raise ValueError('FRESH_ARCHIVE_REQUIRED')
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in files:
            # Fixed metadata makes bundles reproducible across build dates.
            info = zipfile.ZipInfo(name, (2026, 10, 30, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, inputs[name].read_bytes())
    raw = archive.read_bytes()
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError('COMPRESSED_BUNDLE_SIZE_DENIED')
    bundle = output / 'preview-resources'
    bundle.mkdir()
    parts = []
    for index, start in enumerate(range(0, len(raw), 512 * 1024)):
        payload = raw[start:start + 512 * 1024]
        name = 'part-%03d.bin' % index
        (bundle / name).write_bytes(payload)
        parts.append({'name': name, 'size': len(payload), 'sha256': sha(payload)})
    manifest = {'protocol': 'imortal-offline-preview-resources-v1', 'archive_sha256': sha(raw), 'parts': parts, 'files': files}
    manifest_raw = (json.dumps(manifest, separators=(',', ':')) + '\n').encode()
    (bundle / 'manifest.json').write_bytes(manifest_raw)
    ci = output / 'ci_scripts'
    ci.mkdir()
    shutil.copyfile(ROOT / 'scripts/unpack-apple-preview-resources.py', ci / 'unpack_preview_resources.py')
    shutil.copyfile(ROOT / 'scripts/check-apple-preview-distribution.py', ci / 'check_preview_distribution.py')
    spec = importlib.util.spec_from_file_location('hook', ROOT / 'scripts/write-apple-preview-cloud-hook.py')
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    hook.write_hook(output)
    (output / 'README.md').write_bytes(
        b'I-MortalWallet offline UI preview\n\n'
        b'Xcode Cloud verifies the pinned resource bundle in ci_scripts/ci_post_clone.sh.\n'
        b'Run that reviewed script once before opening a fresh local checkout in Xcode.\n'
        b'All four configurations require the generated PreviewBundleVerified.xcconfig.\n'
        b'Existing checkout resources are retained in .WalletPreview-before-resource-bundle.\n'
        b'No downloads, credentials, account activation or wallet signing occur.\n')
    return {'candidate': str(output), 'files': len(files), 'parts': len(parts),
            'archive_bytes': len(raw), 'manifest_sha256': sha(manifest_raw),
            'unix_hook': b'\r' not in (ci / 'ci_post_clone.sh').read_bytes(),
            'production_ready': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-project', type=Path, required=True)
    parser.add_argument('--resources', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.base_project, args.resources, args.output)))
