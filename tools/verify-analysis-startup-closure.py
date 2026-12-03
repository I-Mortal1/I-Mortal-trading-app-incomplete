"""I_Mortal non-root offline startup-closure inventory. Never runs candidate code."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path,PurePosixPath
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    out=parser.parse_args().output.absolute()
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_OFFLINE_OPERATOR_REQUIRED')
    if out.exists() or out.parent.resolve()!=out.parent or not out.is_relative_to(ROOT/'artifacts'):raise ValueError('FRESH_WORKSPACE_OUTPUT_REQUIRED')
    reader=load('startup_image_reader',ROOT/'tools/release-hardening/assemble_receiver_roots.py')
    elf=load('startup_elf_inventory',ROOT/'tools/release-hardening/elf_startup_inventory.py')
    pins={}
    def read(name,expected=None):
        path=PurePosixPath(name)
        if (type(name)is not str or not name or path.is_absolute() or str(path)!=name or '..'in path.parts
            or '\\'in name or ':'in name or path.parts[0]not in ('artifacts','tools','components','deployment')
            or any(p.lower()in('.git','secrets','credentials','protected security','private-review')or p.lower().startswith('.env')for p in path.parts)):
            raise ValueError('FIXED_PUBLIC_INPUT_REQUIRED')
        raw=reader.read(ROOT/name);digest=hashlib.sha256(raw).hexdigest()
        if expected is not None and digest!=expected or name in pins and pins[name]!=digest:raise ValueError('PUBLIC_INPUT_CHANGED')
        pins[name]=digest;return raw
    for path in (Path(__file__),Path(reader.__file__),Path(elf.__file__)):read(path.relative_to(ROOT).as_posix())
    plan=json.loads(read('deployment/production-completion/I_Mortal-replay-build-input.pending.json'))
    if any(plan[name]is not False for name in ('production_ready','live_signing_enabled','credential_enrollment_enabled')):raise ValueError('UNAPPROVED_CANDIDATE_ONLY')
    manifest=json.loads(read(plan['manifest'],plan['manifest_sha256']))
    image=read(plan['candidate'],plan['image_sha256'])
    previous_name='artifacts/I_Mortal-analysis-early-personality-20261104/review.json'
    previous=json.loads(read(previous_name))
    if previous['production_ready']is not False:raise ValueError('UNAPPROVED_CANDIDATE_ONLY')
    entry='artifacts/I_Mortal-analysis-early-personality-20261104/I_Mortal-analysis-node'
    bridge='artifacts/I_Mortal-analysis-early-personality-20261104/I_Mortal-entry-sealed'
    inputs={entry:read(entry,previous['pinned_executable_sha256']),bridge:read(bridge,previous['bridge_sha256']['sealed'])}
    out.mkdir(mode=0o750)
    objects={};phases={}
    with tempfile.TemporaryDirectory(prefix='I_Mortal-startup-inventory-')as temporary:
        base=Path(temporary);snapshot=base/'image.squashfs';snapshot.write_bytes(image);extracted=base/'image'
        result=subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(snapshot)],
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)
        (out/'extract.log').write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
        if result.returncode:raise ValueError('IMAGE_EXTRACTION_FAILED')
        reader.tree(extracted,manifest['files'],manifest['empty_directories'])
        def image_bytes(name):
            meta=manifest['files'][name];raw=reader.read(extracted/name)
            if len(raw)!=meta['size'] or hashlib.sha256(raw).hexdigest()!=meta['sha256']:raise ValueError('IMAGE_MEMBER_MISMATCH')
            return raw
        def inspect(name):
            if name not in objects:
                if len(objects)>=256:raise ValueError('ELF_GRAPH_LIMIT')
                raw=inputs[name]if name in inputs else image_bytes(name)
                row=elf.inspect(raw)
                objects[name]={'sha256':hashlib.sha256(raw).hexdigest(),'size':len(raw),
                    'inside_selected_image':name in manifest['files'],'metadata':row}
            return objects[name]['metadata']
        def resolve(name):
            candidates=[]
            for folder in ('lib/x86_64-linux-gnu','usr/lib/x86_64-linux-gnu','lib64','usr/lib64'):
                path='roots/node/'+folder+'/'+name
                if path in manifest['files']:candidates.append(path)
            if not candidates:return None
            if len({manifest['files'][path]['sha256']for path in candidates})!=1:raise ValueError('AMBIGUOUS_IMAGE_LIBRARY')
            return candidates[0]
        for label,seed in [('bridge_startup',bridge),('entry_startup',entry),('explicit_libnode_load','roots/node/lib/x86_64-linux-gnu/libnode.so.127')]:
            queue=[seed];seen=set();edges={};missing=[];search_paths=[]
            while queue:
                name=queue.pop(0)
                if name in seen:continue
                seen.add(name);row=inspect(name);wanted=list(row['needed'])
                if row['interpreter']:wanted.append(PurePosixPath(row['interpreter']).name)
                if row['custom_search_path']:search_paths.append(name)
                edges[name]={}
                for dependency in wanted:
                    resolved=resolve(dependency);edges[name][dependency]=resolved
                    if resolved is None:missing.append({'object':name,'dependency':dependency})
                    elif resolved not in seen:queue.append(resolved)
            phases[label]={'seed':seed,'objects':sorted(seen),'dependency_edges':edges,'missing':missing,
                'custom_search_paths_require_review':search_paths,'declared_dependencies_present':not missing and not search_paths,
                'actual_execution_order_proven':False,'pre_guard_execution_absent':False,'independently_admitted':False}
        reader.tree(extracted,manifest['files'],manifest['empty_directories'])
    for name,digest in pins.items():reader.pinned(ROOT/name,digest)
    preguard=set(phases['bridge_startup']['objects'])|set(phases['entry_startup']['objects'])
    init_surfaces=[name for name in sorted(preguard)if objects[name]['metadata']['init_function_present'] or objects[name]['metadata']['init_array_slots'] or objects[name]['metadata']['preinit_array_slots']]
    resolvers=[name for name in sorted(preguard)if objects[name]['metadata']['dynamic_ifunc_symbols'] or objects[name]['metadata']['irelative_relocations']]
    report={'title':'I_Mortal exact ELF startup-closure inventory','scope':'offline declared metadata; not execution order, complete resolver coverage or admission',
        'source_sha256':pins,'objects':objects,'phases':phases,'preguard_declared_initialization_surfaces':init_surfaces,
        'preguard_declared_resolver_surfaces':resolvers,'image_sha256':plan['image_sha256'],'manifest_sha256':plan['manifest_sha256'],
        'manifest_files_verified':len(manifest['files']),'launcher_binaries_in_selected_image':False,
        'candidate_code_executed':False,'candidate_loader_invoked':False,'systemd_services_started':0,
        'platform_device_acceptance':{p:False for p in ('windows','linux','android','ios','macos')},
        'browser_acceptance':False,'full_identifier_obfuscation':False,'production_ready':False,
        'credential_enrollment_enabled':False,'live_signing_enabled':False,
        'production_keys_accessed':False,'cloud_resources_modified':False,'protected_trading_model_modified':False,
        'remaining':['Independently admit the exact outer launcher, loader, constructor/resolver closure and dependency bytes before any input.',
            'Bind the separately built launchers into an approved immutable release; source-local diagnostic pins are not release approval.',
            'Establish initial thread/personality state before guard execution; ELF metadata does not prove absence of constructor races.',
            'Review dlopen/NSS/provider resources, kernel and complete memory ABI; declared DT_NEEDED closure is not a complete runtime.',
            'Complete equivalent Windows/Linux/Android/iOS/macOS package/device and browser acceptance and full release transformation.'],
        'reference':'https://gabi.xinuos.com/elf/08-dynamic.html'}
    with (out/'review.json').open('x')as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print('I_Mortal offline startup inventory saved; no candidate executed; production DENY.')

if __name__=='__main__':main()
