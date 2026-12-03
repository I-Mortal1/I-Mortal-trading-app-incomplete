"""I_Mortal operator-only static package inventory; no application imports/builds."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]
MODULES = ('public_verification', 'execution_scope_schema', 'guarded_hsm', 'signed_claims', 'signed_registry', 'registry_ipc', 'jit_scope_resolver')
CUSTODY = ('imortal_custody', 'imortal_custody.common', 'imortal_custody.google_hsm',
           'imortal_custody.kms_resource', 'imortal_custody.root_signer', 'imortal_custody.signer', 'imortal_custody.treasury_jit',
           'imortal_custody.treasury_jit_intent', 'imortal_custody.treasury_jit_native_wire')
NATIVE = ('components/tee-secret-runtime/treasury_jit_request.c', 'components/tee-secret-runtime/treasury_jit_request.h')
PLATFORMS = ('windows', 'linux', 'android', 'ios', 'macos')
FALSE_FLAGS = ('native_bridge_connected', 'independent_services_enrolled', 'external_dependencies_accepted',
               'legacy_packager_integrated', 'build_allowed', 'production_ready', 'live_signing_enabled')


def source_imports(data, name):
    """Conservative source inventory policy, not a Python execution sandbox."""
    imports = set()
    for node in ast.walk(ast.parse(data)):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if any(alias.name == '*' for alias in node.names):
                raise ValueError('WILDCARD_SOURCE_IMPORT_UNACCEPTED')
            if node.level:
                if not name.startswith('imortal_custody.') or node.level != 1 or node.module is None:
                    raise ValueError('UNREVIEWED_RELATIVE_IMPORT')
                imports.add('imortal_custody.'+node.module)
            elif node.module:
                imports.add(node.module)
        # Reject references as well as calls, including assigning an alias to a
        # dynamic builtin before calling it. Attribute checks are conservative.
        elif ((isinstance(node, ast.Name) and node.id in ('__import__', 'eval', 'exec', 'compile'))
              or (isinstance(node, ast.Attribute) and node.attr in ('__import__', 'eval', 'exec'))):
            raise ValueError('DYNAMIC_SOURCE_CLOSURE_UNACCEPTED')
    if any(n.split('.')[0] in ('importlib', 'runpy', 'builtins') for n in imports):
        raise ValueError('DYNAMIC_SOURCE_LOADER_UNACCEPTED')
    return imports


def validate(value):
    fields = {'protocol', 'title', 'modules', 'custody_modules', 'native_sources', 'platforms', 'browser_required', *FALSE_FLAGS}
    if (type(value) is not dict or set(value) != fields
            or value['protocol'] != 'imortal-execution-source-package-plan-v1'
            or value['title'] != 'I_Mortal source-only execution package plan'
            or any(value[k] is not False for k in FALSE_FLAGS) or value['browser_required'] is not True):
        raise ValueError('EXACT_DISABLED_SOURCE_PLAN_REQUIRED')
    for field, expected in (('modules', MODULES), ('custody_modules', CUSTODY), ('native_sources', NATIVE), ('platforms', PLATFORMS)):
        if type(value[field]) is not list or any(type(n) is not str for n in value[field]) or tuple(value[field]) != expected:
            raise ValueError('EXACT_SOURCE_PLAN_MEMBERS_REQUIRED')


def audit():
    # Existing bounded canonical public-source reader; no provider/key imports.
    sys.path.insert(0, str(ROOT/'deployment/production-completion'))
    import check_native_evidence as files
    plan_path = 'components/execution-signing-boundary/I_Mortal-source-package-plan.json'
    raw = files.public_read(ROOT, plan_path, 32768)
    value = files.document(raw); validate(value)
    pins = {plan_path: hashlib.sha256(raw).hexdigest()}
    graph = {}; external = set(); queued = list(MODULES) + ['imortal_custody']

    def location(name):
        if name in MODULES:
            return 'components/execution-signing-boundary/'+name+'.py'
        if name == 'imortal_custody':
            return 'components/tee-wallet-custody/imortal_custody/__init__.py'
        if name.startswith('imortal_custody.') and re.fullmatch(r'imortal_custody\.[a-z_][a-z0-9_]*', name):
            return 'components/tee-wallet-custody/imortal_custody/'+name.split('.')[1]+'.py'
        raise ValueError('UNREGISTERED_FIRST_PARTY_MODULE')

    while queued:
        name = queued.pop(0)
        if name in graph:
            continue
        if len(graph) >= 32:
            raise ValueError('SOURCE_CLOSURE_LIMIT')
        path = location(name); data = files.public_read(ROOT, path, 2*1024*1024)
        pins[path] = hashlib.sha256(data).hexdigest()
        imports = source_imports(data, name)
        dependencies = {'imortal_custody'} if name.startswith('imortal_custody.') else set()
        for imported in imports:
            top = imported.split('.')[0]
            if top in MODULES or top == 'imortal_custody':
                location(imported); dependencies.add(imported); queued.append(imported)
            elif (BASE/(top+'.py')).is_file():
                raise ValueError('UNREGISTERED_LOCAL_IMPORT')
            elif top not in sys.stdlib_module_names:
                external.add(top)
        graph[name] = sorted(dependencies)
    if set(graph) != set(MODULES) | set(CUSTODY):
        raise ValueError('DECLARED_FIRST_PARTY_CLOSURE_DIFFERS')
    for path in NATIVE:
        pins[path] = hashlib.sha256(files.public_read(ROOT, path, 2*1024*1024)).hexdigest()
    builder = 'components/execution-signing-boundary/build_candidate.py'
    contract = 'components/execution-signing-boundary/package_contract.py'
    pins[contract] = hashlib.sha256(files.public_read(ROOT, contract, 2*1024*1024)).hexdigest()
    data = files.public_read(ROOT, builder, 2*1024*1024); pins[builder] = hashlib.sha256(data).hexdigest()
    tree = ast.parse(data)
    if not (isinstance(tree.body[1], ast.Raise) and isinstance(tree.body[1].exc, ast.Call)
            and tree.body[1].exc.args[0].value == 'I_Mortal_PREBUILD_SECURITY_DENIED'):
        raise ValueError('BUILDER_SECURITY_DENIAL_REQUIRED')
    for path, pin in pins.items():
        if hashlib.sha256(files.public_read(ROOT, path, 2*1024*1024)).hexdigest() != pin:
            raise ValueError('SOURCE_CHANGED_DURING_INVENTORY')
    return {'title': 'I_Mortal source-only execution dependency inventory', 'source_sha256': pins,
            'first_party_modules': graph, 'external_dependency_roots': sorted(external),
            'external_dependency_closure_accepted': False, 'native_bridge_connected': False,
            'legacy_packager_integrated': False, 'builder_security_denial_preserved': True,
            'application_modules_imported': False, 'build_run': False,
            'production_ready': False, 'all_five_platforms_accepted': False}


if __name__ == '__main__':
    print(json.dumps(audit(), indent=2))
