"""Build-time, bounded extraction of the pinned offline preview resource bundle.

Never downloads, executes resource content, signs, or handles credentials.
The existing checkout resources are retained in a backup directory.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import uuid
import zipfile

MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_ARCHIVE = 32 * 1024 * 1024
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,160}\Z')
SHA = re.compile(r'[a-f0-9]{64}\Z')


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('DUPLICATE_MANIFEST_KEY')
        result[key] = value
    return result


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unpack(project, expected_manifest_sha):
    project = Path(project).absolute()
    if project.resolve() != project or not SHA.fullmatch(expected_manifest_sha):
        raise ValueError('CANONICAL_PROJECT_AND_PIN_REQUIRED')
    bundle = project / 'preview-resources'
    configuration = project / 'PreviewBundleVerified.xcconfig'
    if configuration.exists() or configuration.is_symlink():
        raise ValueError('FRESH_VERIFIED_CONFIGURATION_REQUIRED')
    manifest_path = bundle / 'manifest.json'
    if bundle.is_symlink() or manifest_path.is_symlink():
        raise ValueError('LINKED_BUNDLE_DENIED')
    with manifest_path.open('rb') as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024 or digest(raw) != expected_manifest_sha:
        raise ValueError('MANIFEST_PIN_MISMATCH')
    manifest = json.loads(raw, object_pairs_hook=unique)
    files, parts = manifest['files'], manifest['parts']
    if manifest['protocol'] != 'imortal-offline-preview-resources-v1' or not isinstance(files, dict) or not 1 <= len(files) <= 5000 or not isinstance(parts, list) or not 1 <= len(parts) <= 64:
        raise ValueError('BUNDLE_SCHEMA_DENIED')
    total = 0
    for name, row in files.items():
        if not NAME.fullmatch(name) or not isinstance(row, dict) or type(row['size']) is not int or not 0 <= row['size'] <= MAX_FILE or not SHA.fullmatch(row['sha256']):
            raise ValueError('RESOURCE_SCHEMA_DENIED')
        total += row['size']
    if total > MAX_TOTAL:
        raise ValueError('EXPANDED_SIZE_DENIED')
    archive = bytearray()
    for index, part in enumerate(parts):
        if part['name'] != 'part-%03d.bin' % index or type(part['size']) is not int or not 0 < part['size'] <= 512 * 1024 or not SHA.fullmatch(part['sha256']):
            raise ValueError('PART_SCHEMA_DENIED')
        path = bundle / part['name']
        if path.is_symlink():
            raise ValueError('LINKED_PART_DENIED')
        with path.open('rb') as stream:
            payload = stream.read(512 * 1024 + 1)
        if len(payload) != part['size'] or digest(payload) != part['sha256']:
            raise ValueError('PART_PIN_MISMATCH')
        archive.extend(payload)
        if len(archive) > MAX_ARCHIVE:
            raise ValueError('ARCHIVE_SIZE_DENIED')
    if digest(archive) != manifest['archive_sha256']:
        raise ValueError('ARCHIVE_PIN_MISMATCH')
    # Validate the complete closed archive before changing the checkout.
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        entries = z.infolist()
        if len(entries) != len(files) or {i.filename for i in entries} != set(files):
            raise ValueError('ARCHIVE_INVENTORY_MISMATCH')
        for item in entries:
            kind = stat.S_IFMT(item.external_attr >> 16)
            if item.flag_bits & 1 or item.is_dir() or kind not in (0, stat.S_IFREG) or item.file_size != files[item.filename]['size']:
                raise ValueError('ARCHIVE_ENTRY_DENIED')
            with z.open(item) as stream:
                payload = stream.read(MAX_FILE + 1)
            if len(payload) != item.file_size or digest(payload) != files[item.filename]['sha256']:
                raise ValueError('RESOURCE_PIN_MISMATCH')
        target = project / 'WalletPreview'
        backup = project / '.WalletPreview-before-resource-bundle'
        if target.is_symlink() or backup.exists():
            raise ValueError('CHECKOUT_TARGET_DENIED')
        if target.exists() and (not target.is_dir() or any(p.is_symlink() or not p.is_file() or p.name not in files for p in target.iterdir())):
            raise ValueError('UNEXPECTED_CHECKOUT_RESOURCES')
        stage = project / ('.WalletPreview-stage-' + uuid.uuid4().hex)
        stage.mkdir(mode=0o700)
        for item in entries:
            with z.open(item) as stream:
                payload = stream.read(MAX_FILE + 1)
            (stage / item.filename).write_bytes(payload)
        if target.exists():
            os.rename(target, backup)
        try:
            os.rename(stage, target)
        except Exception:
            if backup.exists() and not target.exists():
                os.rename(backup, target)
            raise
    configuration.write_text('// Generated only after complete offline resource verification.\nIMORTAL_PREVIEW_RESOURCE_MANIFEST_SHA256 = ' + expected_manifest_sha + '\n', encoding='utf-8')
    print(json.dumps({'offline_preview_resources_verified': len(files), 'production_ready': False}))
    return len(files)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest-sha256', required=True)
    args = parser.parse_args()
    unpack(Path(__file__).resolve().parents[1], args.manifest_sha256)
