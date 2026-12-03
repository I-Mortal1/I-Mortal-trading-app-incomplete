"""I_Mortal operator-only source package contract, no compiler/file/provider ports."""
from pathlib import PurePosixPath
import re
from source_package_plan import MODULES, CUSTODY
COMPILED_TEST_MODULES = ('test_I_Mortal_guarded_hsm_jit_keyfree', 'test_I_Mortal_claim_jit_keyfree', 'test_registry_ipc')
COMPILED_TEST_COUNT = 19
HARDENING_TEST_COUNT = 12


def _extension_suffix(value):
    if type(value) is not str or not re.fullmatch(r'\.[A-Za-z0-9_-]+\.so', value):
        raise ValueError('EXPLICIT_LINUX_SDK_EXTENSION_SUFFIX_REQUIRED')
    return value


def validate_execution_module_names(names, *, extension_suffix):
    suffix = _extension_suffix(extension_suffix)
    if type(names) is not list or len(names) != len(MODULES):
        raise ValueError('EXACT_EXECUTION_MODULES_REQUIRED')
    for name in names:
        if type(name) is not str or not re.fullmatch(r'[a-z][a-z0-9_]*(?:\.[A-Za-z0-9_-]+)*\.so', name):
            raise ValueError('EXACT_EXECUTION_MODULES_REQUIRED')
    if {n.split('.')[0] for n in names} != set(MODULES):
        raise ValueError('EXACT_EXECUTION_MODULES_REQUIRED')
    if set(names) != {name+suffix for name in MODULES}:
        raise ValueError('EXECUTION_MODULE_SDK_ABI_MISMATCH')


def validate_custody_artifacts(artifacts, *, extension_suffix):
    suffix = _extension_suffix(extension_suffix)
    if type(artifacts) is not dict or not 1 <= len(artifacts) <= 10000:
        raise ValueError('CUSTODY_CORE_CLOSURE_REQUIRED')
    for name, pin in artifacts.items():
        if (type(name) is not str or type(pin) is not str or not re.fullmatch(r'[0-9a-f]{64}', pin)
                or '\\' in name or ':' in name or any(ord(c) < 33 or ord(c) > 126 for c in name)):
            raise ValueError('CUSTODY_CORE_CLOSURE_REQUIRED')
        p = PurePosixPath(name)
        if p.is_absolute() or p.as_posix() != name or '..' in p.parts:
            raise ValueError('CUSTODY_CORE_CLOSURE_REQUIRED')
        if name.startswith('imortal_custody/') and name.endswith(('.py','.pyc','.pyo')) and name != 'imortal_custody/__init__.py':
            raise ValueError('CUSTODY_SOURCE_OR_BYTECODE_FALLBACK_FORBIDDEN')
    if 'imortal_custody/__init__.py' not in artifacts:
        raise ValueError('CUSTODY_CORE_CLOSURE_REQUIRED')
    for module in CUSTODY:
        if module == 'imortal_custody':
            continue
        prefix = module.replace('.', '/') + '.'
        matches = [n for n in artifacts if n.startswith(prefix) and n.endswith('.so') and '/' not in n[len(prefix):]]
        if matches != [module.replace('.', '/')+suffix]:
            raise ValueError('CUSTODY_CORE_CLOSURE_REQUIRED')
        if any(n.startswith(module.replace('.', '/')+'/') for n in artifacts):
            raise ValueError('CUSTODY_MODULE_PACKAGE_SHADOW_FORBIDDEN')


def setup_source():
    # Exact constant tuple only. No caller-supplied source/module expressions.
    return ("from setuptools import setup,Extension\nfrom Cython.Build import cythonize\n"
            "setup(name='imortal-execution-hsm-boundary',ext_modules=cythonize([Extension(n,[n+'.py']) for n in "
            + repr(MODULES) + "],compiler_directives={'language_level':3,'binding':False,'embedsignature':False,'annotation_typing':False,'emit_code_comments':False}))\n")
