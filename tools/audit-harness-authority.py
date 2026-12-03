"""Value-free source capability inventory, NOT a sandbox or a secret-absence proof.

Never opens credential/environment files. Reports only paths, hashes, line numbers
and categories. Historical/generated/vendor/model trees require separate review.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

ROOTS = ('components', 'src', 'scripts', 'tools', 'deployment', 'build', 'tests', '.github')
EXCLUDE = {'.git', 'node_modules', 'artifacts', 'obj', 'bin', '.gradle',
           '__pycache__', '.venv', 'venv', 'protected security', 'dependencies',
           'related-artifacts', 'vendor', 'Pods', '.build'}
SUFFIXES = {'.py', '.mjs', '.js', '.cjs', '.ts', '.tsx', '.cs', '.swift', '.kt',
            '.java', '.go', '.c', '.h', '.cpp', '.cc', '.hpp', '.m', '.mm',
            '.rs', '.ps1', '.psm1', '.sh', '.bash', '.html', '.htm', '.vue',
            '.svelte', '.dart', '.rb', '.lua', '.yaml', '.yml'}
PATTERNS = {
    'process-or-code-execution': re.compile(r'child_process|\b(?:execFile|spawnSync|execSync|ProcessBuilder|Runtime\.getRuntime|ProcessStartInfo|Start-Process|Invoke-Expression|subprocess|os\.system|execve|execveat|posix_spawn|Command::new|CommandContext)\b|\beval\s*\(|\bnew\s+Function\b'),
    'ambient-environment': re.compile(r'process\.env|os\.environ|\bgetenv\b|Environment\.GetEnvironmentVariable|ProcessInfo\.processInfo\.environment|System\.getenv|\$env:'),
    'filesystem-or-storage': re.compile(r'node:fs|\b(?:readFile|writeFile|ReadAllText|WriteAllText|ReadAllBytes|FileManager|FileInputStream|FileOutputStream|openSync|openat|fopen|os\.Open|os\.ReadFile|os\.WriteFile)\b|\bopen\s*\('),
    'model-or-tool-dispatch': re.compile(r'tool_calls|runPublicAnalysis|chat/completions|createBankrConversation|createBankrInterpreter|loadNativeRuntime|serveNativeWorker'),
}

def audit(root):
    root = Path(root).resolve(strict=True)
    hashes, findings, gaps, exclusions = {}, [], [], []
    for name in ROOTS:
        start = root/name
        if not start.is_dir() or start.is_symlink():
            gaps.append({'path': name, 'code': 'ROOT_MISSING_OR_LINKED'})
            continue
        def walk_error(error):
            # Do not stringify OS errors: messages may contain private values.
            gaps.append({'path': name, 'code': 'DIRECTORY_ENUMERATION_DENIED'})
        for directory, dirs, files in os.walk(start, followlinks=False, onerror=walk_error):
            base = Path(directory)
            kept = []
            for child in sorted(dirs):
                path = base/child
                rel = path.relative_to(root).as_posix()
                if child in EXCLUDE or child == 'build' and base != root:
                    exclusions.append({'path': rel, 'code': 'SEPARATE_ARTIFACT_REVIEW_REQUIRED'})
                elif path.is_symlink() or path.is_junction():
                    gaps.append({'path': rel, 'code': 'LINK_NOT_FOLLOWED'})
                else:
                    kept.append(child)
            dirs[:] = kept
            for filename in sorted(files):
                path = base/filename
                rel = path.relative_to(root).as_posix()
                if filename.lower().startswith('.env') or any(part.lower() in ('credentials', 'secrets', 'private-review') for part in path.relative_to(root).parts):
                    exclusions.append({'path': rel, 'code': 'PRIVATE_INPUT_NOT_OPENED'})
                    continue
                if path.suffix.lower() not in SUFFIXES:
                    continue
                try:
                    before = path.lstat()
                    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 2*1024*1024:
                        raise ValueError()
                    raw = path.read_bytes()
                    after = path.lstat()
                    if (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(raw) != before.st_size:
                        raise ValueError()
                    hashes[rel] = hashlib.sha256(raw).hexdigest()
                    for number, line in enumerate(raw.decode('utf-8', errors='replace').splitlines(), 1):
                        for category, pattern in PATTERNS.items():
                            if pattern.search(line):
                                findings.append({'path': rel, 'line': number, 'category': category, 'review': 'pending'})
                except (OSError, ValueError):
                    gaps.append({'path': rel, 'code': 'UNREADABLE_CHANGED_LINKED_OR_OVER_LIMIT'})
    return {'scope': 'source-capability-inventory-not-runtime-enforcement',
            'source_files_scanned': len(hashes), 'source_sha256': hashes,
            'findings': findings, 'coverage_gaps': gaps, 'exclusions': exclusions,
            'all_transitive_harnesses_identified': False, 'all_harness_security_accepted': False,
            'installed_package_or_device_acceptance': False, 'production_ready': False,
            'live_signing_enabled': False, 'private_values_recorded': False}

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--report', type=Path, required=True)
    args = p.parse_args()
    result = audit(args.root)
    with args.report.open('x', encoding='utf-8') as output:
        json.dump(result, output, indent=2)
    print(json.dumps({k: result[k] for k in ('source_files_scanned', 'all_harness_security_accepted', 'production_ready')}))
