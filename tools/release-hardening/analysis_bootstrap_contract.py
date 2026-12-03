"""I_Mortal offline launcher-attachment contract. No execution or admission API.

Pure public-data checks only. This module never opens files, starts processes,
reads environment/secrets or grants a model any tools. Consistency is not trust.
"""
from pathlib import PurePosixPath
import re

SOURCE='artifacts/I_Mortal-analysis-early-personality-20261104/'
ROLES={
    'sealed_entry':(SOURCE+'I_Mortal-analysis-node','build-inputs/analysis-bootstrap/I_Mortal-analysis-node'),
    'sealed_bridge':(SOURCE+'I_Mortal-entry-sealed','build-inputs/analysis-bootstrap/I_Mortal-entry-sealed')}
PHASES={'entry_startup':ROLES['sealed_entry'][0],'bridge_startup':ROLES['sealed_bridge'][0],
        'explicit_libnode_load':'roots/node/lib/x86_64-linux-gnu/libnode.so.127'}
FOLDERS=('lib/x86_64-linux-gnu','usr/lib/x86_64-linux-gnu','lib64','usr/lib64')
HEX=re.compile(r'[a-f0-9]{64}\Z')
LIB=re.compile(r'[A-Za-z0-9_+.-]{1,160}\Z')
PLATFORMS=('windows','linux','android','ios','macos')

def path(value):
    if type(value)is not str or not value or '\\'in value or ':'in value:raise ValueError('CANONICAL_PUBLIC_PATH_REQUIRED')
    p=PurePosixPath(value)
    if p.is_absolute() or str(p)!=value or '..'in p.parts or any(v.lower()in('.git','secrets','credentials','protected security')or v.lower().startswith('.env')for v in p.parts):raise ValueError('CANONICAL_PUBLIC_PATH_REQUIRED')
    return value

def validate(manifest,inventory):
    if type(manifest)is not dict or type(inventory)is not dict:raise ValueError('EXACT_DISABLED_DOCUMENTS_REQUIRED')
    for doc in (manifest,inventory):
        if any(doc.get(k)is not False for k in ('production_ready','live_signing_enabled','credential_enrollment_enabled')):raise ValueError('EXACT_DISABLED_DOCUMENTS_REQUIRED')
    if (manifest.get('protocol')!='imortal-analysis-bootstrap-build-input-image-v1'
        or manifest.get('production_entrypoint')is not None or manifest.get('release_approved')is not False
        or manifest.get('active_plan_modified')is not False):raise ValueError('DIAGNOSTIC_BUILD_INPUT_REQUIRED')
    files,objects,mapping=manifest.get('files'),inventory.get('objects'),manifest.get('startup_object_paths')
    if type(files)is not dict or len(files)!=1159 or type(objects)is not dict or len(objects)!=26 or type(mapping)is not dict or set(mapping)!=set(objects):raise ValueError('EXACT_OBJECT_SET_REQUIRED')
    if inventory.get('candidate_code_executed')is not False or inventory.get('candidate_loader_invoked')is not False:raise ValueError('OFFLINE_INVENTORY_REQUIRED')
    if set(k for k in objects if not k.startswith('roots/node/'))!={v[0]for v in ROLES.values()}:raise ValueError('EXACT_LAUNCHER_OBJECTS_REQUIRED')
    roles=manifest.get('analysis_bootstrap_roles')
    if type(roles)is not dict or set(roles)!=set(ROLES):raise ValueError('EXACT_ROLES_REQUIRED')
    for role,(source,target)in ROLES.items():
        row=roles[role]
        if (type(row)is not dict or set(row)!={'path','sha256','diagnostic_build_input_only'}
            or row['path']!=target or row['diagnostic_build_input_only']is not True or mapping[source]!=target):raise ValueError('ROLE_BINDING_MISMATCH')
    seen=set()
    for name,row in objects.items():
        path(name);target=path(mapping[name])
        if target in seen or (name.startswith('roots/node/') and target!=name):raise ValueError('OBJECT_MAPPING_SUBSTITUTED')
        seen.add(target)
        if type(row)is not dict or type(row.get('size'))is not int or not 0<row['size']<=128*1024*1024:raise ValueError('BOUNDED_OBJECT_REQUIRED')
        digest=row.get('sha256')
        if type(digest)is not str or not HEX.fullmatch(digest):raise ValueError('EXACT_OBJECT_DIGEST_REQUIRED')
        file=files.get(target)
        if type(file)is not dict or file.get('sha256')!=digest or file.get('size')!=row['size'] or file.get('mode')!=0o555:raise ValueError('PACKAGED_OBJECT_MISMATCH')
        metadata=row.get('metadata')
        if type(metadata)is not dict or metadata.get('custom_search_path')is not False:raise ValueError('EXACT_OBJECT_METADATA_REQUIRED')
        needed=metadata.get('needed')
        if type(needed)is not list or len(needed)>128 or any(type(v)is not str or not LIB.fullmatch(v) or v in ('.','..')for v in needed) or len(set(needed))!=len(needed):raise ValueError('DEPENDENCY_NAMES_INVALID')
        if metadata.get('interpreter')not in (None,'/lib64/ld-linux-x86-64.so.2'):raise ValueError('INTERPRETER_UNREVIEWED')
    for role,(source,_)in ROLES.items():
        if roles[role]['sha256']!=objects[source]['sha256']:raise ValueError('ROLE_DIGEST_MISMATCH')
    def resolve(name):
        matches=['roots/node/'+folder+'/'+name for folder in FOLDERS if 'roots/node/'+folder+'/'+name in files]
        if not matches:raise ValueError('DEPENDENCY_NOT_PACKAGED')
        if len({files[p]['sha256']for p in matches})!=1:raise ValueError('DEPENDENCY_ALIAS_AMBIGUOUS')
        return matches[0]
    phases=inventory.get('phases')
    if type(phases)is not dict or set(phases)!=set(PHASES):raise ValueError('EXACT_PHASES_REQUIRED')
    covered=set()
    for label,seed in PHASES.items():
        phase=phases[label]
        if (type(phase)is not dict or phase.get('seed')!=seed or phase.get('declared_dependencies_present')is not True
            or phase.get('missing')!=[] or phase.get('custom_search_paths_require_review')!=[]):raise ValueError('PHASE_DECLARATION_INVALID')
        declared,edges=phase.get('objects'),phase.get('dependency_edges')
        if (type(declared)is not list or not 1<=len(declared)<=26 or any(type(v)is not str for v in declared)
            or len(set(declared))!=len(declared) or not set(declared)<=set(objects) or seed not in declared
            or type(edges)is not dict or set(edges)!=set(declared)):raise ValueError('PHASE_EDGE_SET_INCOMPLETE')
        reached=set();queue=[seed]
        while queue:
            name=queue.pop(0)
            if name in reached:continue
            if name not in edges:raise ValueError('PHASE_TARGET_UNDECLARED')
            reached.add(name);metadata=objects[name]['metadata'];wanted=list(metadata['needed'])
            if metadata.get('interpreter'):wanted.append(PurePosixPath(metadata['interpreter']).name)
            links=edges[name]
            if type(links)is not dict or set(links)!=set(wanted):raise ValueError('DEPENDENCY_EDGE_OMITTED')
            for library in wanted:
                target=resolve(library)
                if links[library]!=target or target not in objects:raise ValueError('DEPENDENCY_TARGET_SUBSTITUTED')
                queue.append(target)
        if reached!=set(declared):raise ValueError('UNREACHABLE_PHASE_OBJECT')
        covered.update(reached)
    if covered!=set(objects):raise ValueError('UNREFERENCED_STARTUP_OBJECT')
    return {'title':'I_Mortal exact launcher-attachment contract review',
        'protocol':'imortal-analysis-launcher-attachment-review-v1','packaging_consistent':True,
        'objects_verified':26,'dependency_graphs_verified':3,'launch_allowed':False,
        'launch_blockers':['DIAGNOSTIC_BUILD_INPUT_PROTOCOL_ONLY','PRODUCTION_ENTRYPOINT_UNSET',
            'FIXED_TEST_SCRIPT_ABI_REQUIRES_REPLACEMENT','AUTHENTICATED_PRODUCTION_IPC_NOT_WIRED',
            'IMMUTABLE_OUTER_LOADER_ADMISSION_PENDING','INITIAL_THREAD_STATE_NOT_ACCEPTED',
            'INDEPENDENT_APPROVAL_AND_CURRENT_TRUST_PENDING','HARDWARE_AND_FIVE_PLATFORM_ACCEPTANCE_PENDING',
            'FULL_RELEASE_TRANSFORMATION_PENDING'],
        'diagnostic_script_present_in_image':'roots/node/test/probe.mjs' in files,
        'platform_acceptance':{p:False for p in PLATFORMS},'browser_acceptance':False,
        'full_identifier_obfuscation':False,'production_ready':False,
        'credential_enrollment_enabled':False,'live_signing_enabled':False}

def validate_source(base,inventory):
    """Check a proposed build before extraction/output, without changing inputs."""
    if (type(base)is not dict or type(inventory)is not dict or type(base.get('files'))is not dict
        or len(base['files'])!=1157 or base.get('production_entrypoint')is not None
        or any(base.get(k)is not False for k in ('production_ready','live_signing_enabled','release_approved'))
        or base.get('credential_enrollment_enabled',False)is not False):raise ValueError('EXACT_DISABLED_SOURCE_REQUIRED')
    objects=inventory.get('objects')
    if type(objects)is not dict or len(objects)!=26:raise ValueError('EXACT_OBJECT_SET_REQUIRED')
    files=dict(base['files']);mapping={};roles={}
    for name in objects:
        if name.startswith('roots/node/'):mapping[name]=name
    for role,(source,target)in ROLES.items():
        if source not in objects or target in files:raise ValueError('SOURCE_LAUNCHER_OR_DESTINATION_INVALID')
        row=objects[source]
        if type(row)is not dict:raise ValueError('BOUNDED_OBJECT_REQUIRED')
        files[target]={'sha256':row.get('sha256'),'size':row.get('size'),'mode':0o555}
        mapping[source]=target;roles[role]={'path':target,'sha256':row.get('sha256'),'diagnostic_build_input_only':True}
    proposed={'protocol':'imortal-analysis-bootstrap-build-input-image-v1','files':files,'startup_object_paths':mapping,
        'analysis_bootstrap_roles':roles,'production_entrypoint':None,'release_approved':False,'active_plan_modified':False,
        'production_ready':False,'live_signing_enabled':False,'credential_enrollment_enabled':False}
    return validate(proposed,inventory)
