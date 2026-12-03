#!/usr/bin/env python3
"""Inventory first-party release surfaces; incomplete coverage never passes a gate.

Readable development source, tests and operator tooling are retained. This report
does not establish that a release was transformed, measured, signed or deployed.
"""
import argparse
import json
import os
from pathlib import Path

EXCLUDE = {'.git', '.codex', '.aws', '.agents', '.local', '.cache', 'node_modules', 'obj', 'bin',
           'build', '.gradle', '__pycache__', 'artifacts', '.venv', 'venv'}
EXTENSIONS = {'.cs', '.kt', '.swift', '.py', '.mjs', '.js', '.go', '.rs', '.sol', '.ps1', '.sh',
              '.c', '.cc', '.cpp', '.h', '.hpp', '.ts', '.tsx', '.jsx', '.fs',
              '.sql', '.html', '.css', '.kts', '.gradle', '.xml', '.xcconfig',
              '.props', '.targets', '.csproj', '.json', '.toml', '.yaml', '.yml'}


def inventory(root):
    groups = {}
    linked = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        base = Path(directory)
        for name in dirs + files:
            path = base / name
            if (name not in EXCLUDE or name=='build' and base==root) and path.is_symlink():
                linked.append(str(path.relative_to(root)))
        dirs[:] = sorted(d for d in dirs if (d not in EXCLUDE or d=='build' and base==root) and not (base / d).is_symlink())
        for name in sorted(files):
            path = base / name
            if path.suffix in EXTENSIONS and not path.is_symlink():
                groups.setdefault(path.suffix, []).append(str(path.relative_to(root)))
    return dict(scope='source-census-not-artifact-acceptance', files=groups, linked_paths=linked,
        root_build_directory_exempted_from_generated_exclusion=True,
        pending_requirements=[
            'Final Windows desktop transformed application and hardware acceptance',
            'Final Android application R8 and biometric/device acceptance',
            'iOS/macOS identifier transformation and Xcode/archive/device acceptance',
            'Python native compilation is not full identifier obfuscation; portable image acceptance pending',
            'Immutable deployment/bootstrap artifacts require separate measured release review',
            'Other native/core executable surfaces require toolchain-specific transformation and acceptance',
            'Every shipped executable artifact needs exact-hash transformed runtime acceptance'],
        inventory_only_surfaces=['SQL migrations, markup/styles and build/configuration files are counted, not certified as obfuscated'],
        preserved_surfaces=[
            'Public APIs, serialization fields, native/OS entry points, protocol strings',
            'Auditable on-chain contract source/ABI and third-party licenses',
            'Readable development source, tests and non-distributed operator tooling'],
        all_release_surfaces_accepted=False, production_ready=False, live_signing_enabled=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--require-complete', action='store_true')
    args = parser.parse_args()
    if args.report.exists():
        raise SystemExit('Fresh report required')
    result = inventory(args.source.resolve(strict=True))
    args.report.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(source_files=sum(map(len,result['files'].values())),
                         all_release_surfaces_accepted=False, cloud_changes=False)))
    if args.require_complete:
        raise SystemExit('INCOMPLETE_RELEASE_COVERAGE: see pending_requirements; no activation permitted')
