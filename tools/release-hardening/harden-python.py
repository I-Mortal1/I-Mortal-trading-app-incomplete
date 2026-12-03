#!/usr/bin/env python3
"""Build a source-free, ABI-specific software candidate; never approves deployment.

Native compilation/stripping is reverse-engineering resistance, not full identifier
obfuscation. Generated C, intermediate files and logs stay in private_work.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import importlib.util

_material_spec=importlib.util.spec_from_file_location('python_release_material',Path(__file__).with_name('private_material.py'))
_material=importlib.util.module_from_spec(_material_spec);_material_spec.loader.exec_module(_material)
_custody_spec=importlib.util.spec_from_file_location('python_native_custody',Path(__file__).with_name('native_key_custody.py'))
_custody=importlib.util.module_from_spec(_custody_spec);_custody_spec.loader.exec_module(_custody)
_wheel_spec=importlib.util.spec_from_file_location('python_wheel_custody',Path(__file__).with_name('wheel_custody.py'))
_wheel=importlib.util.module_from_spec(_wheel_spec);_wheel_spec.loader.exec_module(_wheel)

BUILD_EXT_PROFILE = '''from setuptools.command.build_ext import build_ext
def no_runtime_search_path(arguments):
    result=[]; skip=False
    for item in arguments:
        if skip:
            skip=False; continue
        if item in ('-Wl,-rpath','-Wl,-rpath-link','-R'):
            skip=True; continue
        if item.startswith(('-Wl,-rpath,','-Wl,-rpath=','-Wl,-rpath-link,','-Wl,-rpath-link=')) or item.startswith('-R'):
            continue
        result.append(item)
    return result
class NoRuntimeSearchPathBuild(build_ext):
    def build_extensions(self):
        for name in ('linker_so','linker_so_cxx','linker_exe'):
            values=getattr(self.compiler,name,None)
            if isinstance(values,list):setattr(self.compiler,name,no_runtime_search_path(values))
        self.compiler.runtime_library_dirs=[]
        for extension in self.extensions:extension.runtime_library_dirs=[]
        super().build_extensions()
'''


def verify_snapshot(snapshot):
    for source, copied, expected in snapshot:
        for path in (source, copied):
            if (path.resolve()!=path or not path.is_file()
                    or hashlib.sha256(path.read_bytes()).hexdigest()!=expected):
                raise ValueError('Source snapshot changed; candidate unapproved')


def verify_native_custody_snapshot(artifacts,output,reports):
    if set(reports)!={str(p.relative_to(output)) for p in artifacts}:
        raise ValueError('COMPLETE_NATIVE_CUSTODY_INSPECTION_REQUIRED')
    for path in artifacts:
        report=reports[str(path.relative_to(output))]
        if (path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1
                or report.get('no_known_forbidden_symbols') is not True
                or hashlib.sha256(path.read_bytes()).hexdigest()!=report.get('artifact_sha256')):
            raise ValueError('NATIVE_CUSTODY_BYTES_CHANGED')


def build(root, output, private, profile='all'):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    import Cython
    import setuptools
    if Cython.__version__ != '3.1.4' or setuptools.__version__ != '80.9.0':
        raise ValueError('Pinned Cython 3.1.4 and setuptools 80.9.0 required')
    paths = [Path(p).absolute() for p in (root, output, private)]
    for p in paths:
        if p.resolve() != p or any(x.is_symlink() for x in (p, *p.parents)):
            raise ValueError('Canonical non-linked paths required')
    root, output, private = paths
    if profile not in ('all', 'linux-host'):
        raise ValueError('Unknown compilation profile')
    if any(a == b or a in b.parents or b in a.parents
           for a, b in ((root, output), (root, private), (output, private))):
        raise ValueError('Source, output and private work must not overlap')
    if output.exists() or private.exists():
        raise ValueError('Fresh output and private work required')
    if profile == 'all':
        verifier_path = (Path(__file__).resolve().parents[2] / 'deployment' /
                         'registration-core' / 'immutable-worker' / 'verify-account-access-image.py')
        spec = importlib.util.spec_from_file_location('account_access_image_roster', verifier_path)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        verifier.validate_core_source_tree(root)
        sources = [root / name for name in sorted(verifier.CORE_SOURCES)]
    else:
        sources = [root / 'components/linux-device-host/host.py']
    if len(sources) < (2 if profile == 'all' else 1) or any(p.resolve() != p or not p.is_file() for p in sources):
        raise ValueError('Expected regular source files')
    for source in sources:
        _material.assert_public_content(source.name,source.read_bytes())
    private.mkdir(mode=0o700, parents=True)
    os.chmod(private, 0o700)
    output.mkdir(parents=True)
    entries = []; snapshot = []
    for p in sources:
        name = 'imortal_host' if p.name == 'host.py' else 'imortal_custody.' + p.stem
        destination = private / 'source' / (name.replace('.', '/') + '.py')
        destination.parent.mkdir(parents=True, exist_ok=True)
        raw=p.read_bytes();_material.assert_public_content(p.name,raw);expected=hashlib.sha256(raw).hexdigest()
        destination.write_bytes(raw);snapshot.append((p,destination,expected))
        entries.append((name, str(destination)))
    verify_snapshot(snapshot)
    setup = private / 'compile.py'
    metadata = ("name='imortal-linux-host',version='0.1.0',entry_points={'console_scripts':['imortal-linux-host=imortal_host:run_cli']},"
                if profile == 'linux-host' else "name='imortal-private-candidate',")
    setup.write_text('from setuptools import setup, Extension\nfrom Cython.Build import cythonize\n'
        + 'from Cython.Compiler import Options\nOptions.docstrings = False\n'
        + BUILD_EXT_PROFILE
        + 'entries = ' + repr(entries) + '\n'
        + "setup(" + metadata + "cmdclass={'build_ext':NoRuntimeSearchPathBuild},ext_modules=cythonize(\n"
        + "[Extension(n,[p],extra_compile_args=['-O2','-g0','-fvisibility=hidden']) for n,p in entries],\n"
        + "compiler_directives={'language_level':3,'annotation_typing':False,"
        + "'binding':True,'embedsignature':False,'emit_code_comments':False}, nthreads=2))\n")
    with (private / 'build.log').open('w') as log:
        subprocess.run([sys.executable, str(setup), 'build_ext', '--parallel', '2',
                        '--build-lib', str(output), '--build-temp', str(private / 'objects')],
                       cwd=private, stdout=log, stderr=subprocess.STDOUT, check=True)
    verify_snapshot(snapshot)
    artifacts = sorted(output.rglob('*.so'))
    if len(artifacts) != len(sources):
        raise ValueError('Incomplete native candidate')
    native_custody_checks={}
    for artifact in artifacts:
        subprocess.run(['strip', '--strip-unneeded', str(artifact)], check=True)
        dynamic=subprocess.run(['readelf','-d',str(artifact)],capture_output=True,text=True,timeout=10,check=True).stdout
        if '(RPATH)' in dynamic or '(RUNPATH)' in dynamic:
            raise ValueError('Unapproved runtime dependency search path in compiled artifact')
        custody=_custody.audit(artifact)
        if custody['no_known_forbidden_symbols'] is not True:
            raise ValueError('NATIVE_PRIVATE_KEY_API_REJECTED')
        native_custody_checks[str(artifact.relative_to(output))]=custody
    distributions = {};wheel_custody_checks={}
    if profile == 'linux-host':
        with (private / 'wheel-build.log').open('w') as log:
            subprocess.run([sys.executable, str(setup), 'build', '--build-lib', str(output),
                            '--build-temp', str(private / 'objects'), 'bdist_wheel', '--skip-build',
                            '--bdist-dir', str(private / 'wheel-stage'), '--dist-dir', str(output)],
                           cwd=private, stdout=log, stderr=subprocess.STDOUT, check=True)
        wheels = list(output.glob('*.whl'))
        if len(wheels) != 1:
            raise ValueError('Exactly one native host wheel required')
        wheel_review=_wheel.verify(wheels[0],native_custody_checks)
        wheel_custody_checks[wheels[0].name]=wheel_review
        distributions = {wheels[0].name: wheel_review['wheel_sha256']}
    verify_snapshot(snapshot)
    verify_native_custody_snapshot(artifacts,output,native_custody_checks)
    for key,report in wheel_custody_checks.items():_wheel.verify_snapshot(output/key,report)
    inventory = dict(scope='compiled-python-software-candidate-only',
        profile=profile, soabi=sysconfig.get_config_var('SOABI'),
        python=sys.version, cython=Cython.__version__, setuptools=setuptools.__version__,
        sources={str(p.relative_to(root)): expected for p,_,expected in snapshot},
        artifacts={str(p.relative_to(output)): hashlib.sha256(p.read_bytes()).hexdigest() for p in artifacts},
        distributions=distributions,
        wheel_custody_checks=wheel_custody_checks,
        native_custody_checks=native_custody_checks,native_custody_checks_are_hardware_acceptance=False,
        docstrings_removed=True, hidden_native_visibility=True, unneeded_symbols_removed=True,
        dynamic_library_search_paths=False,
        full_identifier_obfuscation=False, transformed_runtime_tests_passed=False,
        hardware_attestation_verified=False, production_ready=False, live_signing_enabled=False,
        release_approved=False)
    (output / 'inventory.json').write_text(json.dumps(inventory, indent=2) + '\n')


if __name__ == '__main__':
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--private-work', required=True)
    parser.add_argument('--profile', choices=['all','linux-host'], default='all')
    args = parser.parse_args()
    build(args.source, args.output, args.private_work, args.profile)
