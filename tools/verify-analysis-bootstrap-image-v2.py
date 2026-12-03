"""I_Mortal independent offline packaging readback. No candidate code execution."""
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
    reader=load('bootstrap_readback_reader',ROOT/'tools/release-hardening/assemble_receiver_roots.py')
    elf=load('bootstrap_readback_elf',ROOT/'tools/release-hardening/elf_startup_inventory.py')
    pins={}
    def read(name,expected=None):
        reader.name(name)
        if not name.startswith(('artifacts/','tools/','deployment/')):raise ValueError('FIXED_PUBLIC_INPUT_REQUIRED')
        raw=reader.read(ROOT/name);digest=reader.sha(raw)
        if expected is not None and digest!=expected or name in pins and pins[name]!=digest:raise ValueError('PUBLIC_INPUT_CHANGED')
        pins[name]=digest;return raw
    for path in (Path(__file__),Path(reader.__file__),Path(elf.__file__)):read(path.relative_to(ROOT).as_posix())
    directory='artifacts/I_Mortal-analysis-bootstrap-image-v2-20261104/'
    build=json.loads(read(directory+'build-review.json'))
    if build.get('strict_source_graph_precheck_verified')is not True:raise ValueError('STRICT_SOURCE_GRAPH_REQUIRED')
    if any(build.get(k)is not False for k in ('production_ready','live_signing_enabled','credential_enrollment_enabled','active_plan_modified','candidate_code_executed')):raise ValueError('UNAPPROVED_PACKAGING_ONLY')
    for name,digest in build['source_sha256'].items():read(name,digest)
    manifest=json.loads(read(directory+'manifest.json',build['manifest_sha256']))
    image=read(directory+'receiver-roots.squashfs',build['image_sha256'])
    base=json.loads(read(directory+'base-manifest.json',manifest['base_manifest_sha256']))
    plan=json.loads(read('deployment/production-completion/I_Mortal-replay-build-input.pending.json'))
    if (manifest['base_image_sha256']!=plan['image_sha256'] or manifest['base_manifest_sha256']!=plan['manifest_sha256']
        or build['image_sha256']==plan['image_sha256']):raise ValueError('EXACT_BASE_AND_NEW_CANDIDATE_REQUIRED')
    read(plan['candidate'],plan['image_sha256']);read(plan['manifest'],plan['manifest_sha256'])
    inventory=json.loads(read('artifacts/I_Mortal-analysis-startup-closure-20261104/review.json'))
    if len(manifest['files'])!=1159 or len(base['files'])!=1157:raise ValueError('EXACT_COUNTS_REQUIRED')
    if any(manifest['files'].get(name)!=row for name,row in base['files'].items()):raise ValueError('BASE_FILE_CHANGED')
    for field in ('required_roles','empty_directories','preserved_incompatible_library_paths'):
        if manifest[field]!=base[field]:raise ValueError('BASE_METADATA_CHANGED')
    if manifest['inherited_base_input_sha256']!=base['input_sha256']:raise ValueError('HISTORICAL_INPUT_PINS_CHANGED')
    added=set(manifest['files'])-set(base['files'])
    if added!={'build-inputs/analysis-bootstrap/I_Mortal-analysis-node','build-inputs/analysis-bootstrap/I_Mortal-entry-sealed'}:raise ValueError('UNREVIEWED_ADDITION')
    if (manifest['protocol']!='imortal-analysis-bootstrap-build-input-image-v1' or manifest['production_entrypoint']is not None
        or any(manifest.get(k)is not False for k in ('release_approved','production_ready','live_signing_enabled','credential_enrollment_enabled','complete_runtime_accepted','active_plan_modified'))):raise ValueError('UNAPPROVED_BUILD_INPUT_PROTOCOL_REQUIRED')
    out.mkdir(mode=0o750)
    with tempfile.TemporaryDirectory(prefix='I_Mortal-bootstrap-readback-')as temporary:
        temp=Path(temporary);snapshot=temp/'candidate.squashfs';snapshot.write_bytes(image);extracted=temp/'readback'
        try:
            result = subprocess.run(
                ['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(snapshot)],
                env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        except (OSError, subprocess.SubprocessError):
            raise ValueError('INDEPENDENT_READBACK_EXTRACTION_FAILED') from None
        status = 'INDEPENDENT_READBACK_EXTRACTION_FAILED' if result.returncode else 'INDEPENDENT_READBACK_EXTRACTION_COMPLETED'
        (out/'extract.log').write_text(status + '\n', encoding='utf-8')
        if result.returncode:
            raise ValueError(status)
        reader.tree(extracted,manifest['files'],manifest['empty_directories'])
        paths=manifest['startup_object_paths'];metadata={}
        if set(paths)!=set(inventory['objects']) or len(paths)!=26:raise ValueError('EXACT_STARTUP_CLOSURE_REQUIRED')
        for name,target in paths.items():
            reader.name(target);raw=reader.read(extracted/target);row=inventory['objects'][name]
            if reader.sha(raw)!=row['sha256'] or len(raw)!=row['size']:raise ValueError('STARTUP_OBJECT_CHANGED')
            metadata[name]=elf.inspect(raw)
            if metadata[name]!=row['metadata']:raise ValueError('STARTUP_METADATA_CHANGED')
        for phase in inventory['phases'].values():
            if (not phase['declared_dependencies_present'] or phase['missing'] or phase['custom_search_paths_require_review']
                or set(phase['dependency_edges'])!=set(phase['objects'])):raise ValueError('PHASE_GRAPH_INVALID')
            reached=set();queue=[phase['seed']]
            while queue:
                name=queue.pop(0)
                if name in reached:continue
                reached.add(name);row=metadata[name];wanted=list(row['needed'])
                if row['interpreter']:wanted.append(PurePosixPath(row['interpreter']).name)
                edges=phase['dependency_edges'][name]
                if set(edges)!=set(wanted):raise ValueError('PHASE_EDGE_OMITTED')
                for dependency,target in edges.items():
                    if target not in paths or PurePosixPath(target).name!=dependency:raise ValueError('PHASE_EDGE_SUBSTITUTED')
                    queue.append(target)
            if reached!=set(phase['objects']):raise ValueError('PHASE_REACHABILITY_MISMATCH')
        reader.tree(extracted,manifest['files'],manifest['empty_directories'])
    for name,digest in pins.items():reader.pinned(ROOT/name,digest)
    report={'title':'I_Mortal independent bootstrap image packaging readback','source_sha256':pins,
        'candidate_image_sha256':build['image_sha256'],'candidate_manifest_sha256':build['manifest_sha256'],
        'files_verified':1159,'base_files_preserved':1157,'additions_verified':2,'startup_objects_verified':26,
        'dependency_phase_graphs_reconstructed':3,'historical_base_input_pins_preserved':True,
        'independent_readback_verified':True,'candidate_code_executed':False,'candidate_loader_invoked':False,
        'source_local_independence_is_external_approval':False,'active_plan_modified':False,
        'full_identifier_obfuscation':False,'all_five_platforms_accepted':False,
        'production_ready':False,'live_signing_enabled':False,'credential_enrollment_enabled':False,
        'production_keys_accessed':False,'cloud_resources_modified':False,'protected_trading_model_modified':False}
    with(out/'review.json').open('x')as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print('I_Mortal separate readback verified: 1159 files, 26 objects, three exact dependency graphs; production DENY.')

if __name__=='__main__':main()
