"""Write the fixed, pinned Xcode Cloud hook with Unix bytes on every host."""
import argparse
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def hook_bytes(pin):
    if not re.fullmatch(r'[a-f0-9]{64}', pin):
        raise ValueError('MANIFEST_SHA256_REQUIRED')
    return ('#!/bin/sh\nset -eu\npython3 -I -B "$(dirname "$0")/unpack_preview_resources.py" --manifest-sha256 ' + pin + '\n'
            'python3 -I -B "$(dirname "$0")/check_preview_distribution.py" "$(dirname "$0")/.."\n').encode('ascii')


def write_hook(project):
    project = Path(project).absolute()
    if project.resolve() != project or not project.is_relative_to(ROOT / 'artifacts'):
        raise ValueError('CANONICAL_ARTIFACT_PROJECT_REQUIRED')
    manifest = project / 'preview-resources/manifest.json'
    raw = manifest.read_bytes()
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError('BOUNDED_MANIFEST_REQUIRED')
    output = project / 'ci_scripts/ci_post_clone.sh'
    expected = hook_bytes(hashlib.sha256(raw).hexdigest())
    if output.is_symlink() or output.exists() and output.read_bytes().replace(b'\r\n', b'\n') != expected:
        raise ValueError('EXISTING_HOOK_REQUIRES_REVIEW')
    output.write_bytes(expected)
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    print(write_hook(parser.parse_args().project))
