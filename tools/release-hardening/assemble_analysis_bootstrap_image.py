"""I_Mortal offline analysis-bootstrap build-input image. No runtime activation.

Preserves the entire selected base image and adds the two exact diagnostic
launchers outside automatically mounted runtime roots. No entrypoint, approval,
production signer, credentials or replacement strategy is generated.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
SOURCE='artifacts/I_Mortal-analysis-early-personality-20261104/'
ROLES={
    'sealed_entry':(SOURCE+'I_Mortal-analysis-node','build-inputs/analysis-bootstrap/I_Mortal-analysis-node'),
    'sealed_bridge':(SOURCE+'I_Mortal-entry-sealed','build-inputs/analysis-bootstrap/I_Mortal-entry-sealed')}

def validate(base,inventory):
    if type(base)is not dict or type(inventory)is not dict:raise ValueError('EXACT_DISABLED_INPUTS_REQUIRED')
    for row in (base,inventory):
        if any(row.get(k)is not False for k in ('production_ready','live_signing_enabled')):raise ValueError('EXACT_DISABLED_INPUTS_REQUIRED')
    if base.get('production_entrypoint')is not None or base.get('release_approved')is not False:raise ValueError('UNAPPROVED_BASE_REQUIRED')
    files=base.get('files');objects=inventory.get('objects')
    if type(files)is not dict or len(files)!=1157 or type(objects)is not dict or len(objects)!=26:raise ValueError('EXACT_INVENTORY_REQUIRED')
    if inventory.get('candidate_code_executed')is not False or inventory.get('candidate_loader_invoked')is not False:raise ValueError('OFFLINE_INVENTORY_REQUIRED')
    if set(name for name in objects if not name.startswith('roots/node/'))!={v[0]for v in ROLES.values()}:raise ValueError('EXACT_LAUNCHERS_REQUIRED')
    for source,target in ROLES.values():
        if target in files:raise ValueError('DESTINATION_COLLISION')
        row=objects[source]
        if row.get('inside_selected_image')is not False or not row.get('metadata',{}).get('dynamic'):raise ValueError('DIAGNOSTIC_LAUNCHER_REQUIRED')
    for name,row in objects.items():
        if type(row)is not dict or type(row.get('size'))is not int or not 0<row['size']<=128*1024*1024:raise ValueError('BOUNDED_OBJECT_REQUIRED')
        digest=row.get('sha256')
        if type(digest)is not str or len(digest)!=64 or any(v not in '0123456789abcdef'for v in digest):raise ValueError('EXACT_OBJECT_PIN_REQUIRED')
        if name.startswith('roots/node/'):
            if name not in files or files[name].get('sha256')!=digest or files[name].get('size')!=row['size']:raise ValueError('BASE_CLOSURE_MISMATCH')
    phases=inventory.get('phases')
    if type(phases)is not dict or set(phases)!={'bridge_startup','entry_startup','explicit_libnode_load'}:raise ValueError('EXACT_PHASES_REQUIRED')
    for phase in phases.values():
        if phase.get('declared_dependencies_present')is not True or phase.get('missing') or phase.get('custom_search_paths_require_review'):raise ValueError('DECLARED_CLOSURE_INCOMPLETE')
        if not set(phase.get('objects',()))<=set(objects):raise ValueError('DECLARED_CLOSURE_INCOMPLETE')
        for needed in phase.get('dependency_edges',{}).values():
            if any(target not in objects for target in needed.values()):raise ValueError('DECLARED_CLOSURE_INCOMPLETE')
    return True

def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_OFFLINE_BUILDER_REQUIRED')
    output=Path(output).absolute()
    if output.exists() or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts'):raise ValueError('FRESH_WORKSPACE_OUTPUT_REQUIRED')
    spec=importlib.util.spec_from_file_location('bootstrap_image_reader',ROOT/'tools/release-hardening/assemble_receiver_roots.py')
    reader=importlib.util.module_from_spec(spec);spec.loader.exec_module(reader)
    pins={}
    def read(name,expected=None):
        reader.name(name)
        if not name.startswith(('artifacts/','tools/','deployment/')):raise ValueError('PUBLIC_BUILD_INPUT_REQUIRED')
        raw=reader.read(ROOT/name);digest=hashlib.sha256(raw).hexdigest()
        if expected is not None and digest!=expected or name in pins and pins[name]!=digest:raise ValueError('PUBLIC_INPUT_CHANGED')
        pins[name]=digest;return raw
    for p in (Path(__file__),Path(reader.__file__)):read(p.relative_to(ROOT).as_posix())
    plan=json.loads(read('deployment/production-completion/I_Mortal-replay-build-input.pending.json'))
    if any(plan.get(k)is not False for k in ('production_ready','live_signing_enabled','credential_enrollment_enabled')):raise ValueError('DISABLED_PLAN_REQUIRED')
    final=json.loads(read('artifacts/I_Mortal-analysis-startup-closure-20261104-review/final-review.json'))
    if final.get('production_ready')is not False or final.get('new_runtime_accepted')is not False:raise ValueError('UNAPPROVED_INVENTORY_REQUIRED')
    inventory=json.loads(read(final['inventory_report'],final['inventory_report_sha256']))
    base_raw=read(plan['manifest'],plan['manifest_sha256']);base=json.loads(base_raw)
    image=read(plan['candidate'],plan['image_sha256'])
    if inventory['image_sha256']!=plan['image_sha256'] or inventory['manifest_sha256']!=plan['manifest_sha256']:raise ValueError('IMAGE_PAIR_MISMATCH')
    validate(base,inventory)
    launchers={source:read(source,inventory['objects'][source]['sha256'])for source,_ in ROLES.values()}
    output.mkdir(mode=0o750)
    safe={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    def run(args,timeout):
        result=subprocess.run(args,env=safe,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=timeout)
        if result.returncode:raise ValueError('BUILD_TOOL_FAILED:'+Path(args[0]).name+':'+result.stderr[-1000:])
        return result
    with tempfile.TemporaryDirectory(prefix='I_Mortal-bootstrap-image-')as temporary:
        temp=Path(temporary);snapshot=temp/'base.squashfs';snapshot.write_bytes(image);extracted=temp/'base'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(snapshot)],120)
        reader.tree(extracted,base['files'],base['empty_directories'])
        entries={name:(extracted/name,row['sha256'])for name,row in base['files'].items()}
        for role,(source,target)in ROLES.items():entries[target]=(ROOT/source,inventory['objects'][source]['sha256'])
        rows=reader.stage(entries,temp/'assembled',base['empty_directories'])
        if len(rows)!=1159 or any(rows[name]!=row for name,row in base['files'].items()):raise ValueError('BASE_NOT_PRESERVED')
        candidate=output/'receiver-roots.squashfs'
        command=['/usr/bin/mksquashfs',str(temp/'assembled'),str(candidate),'-noappend','-all-root','-root-mode','0555',
                 '-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress']
        run(command,300);second=temp/'second.squashfs';command[2]=str(second);run(command,300)
        new_image=reader.read(candidate)
        if new_image!=reader.read(second):raise ValueError('NONREPRODUCIBLE_IMAGE')
        for i,snapshot in enumerate((candidate,second)):
            readback=temp/('readback-'+str(i))
            run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(readback),str(snapshot)],120)
            reader.tree(readback,rows,base['empty_directories'])
        reader.tree(extracted,base['files'],base['empty_directories'])
        for name,digest in pins.items():reader.pinned(ROOT/name,digest)
        for source,raw in launchers.items():
            if reader.read(ROOT/source)!=raw:raise ValueError('LAUNCHER_CHANGED')
    object_paths={name:name if name.startswith('roots/node/')else next(target for source,target in ROLES.values()if source==name)for name in inventory['objects']}
    for name,target in object_paths.items():
        row=inventory['objects'][name]
        if rows[target]['sha256']!=row['sha256'] or rows[target]['size']!=row['size']:raise ValueError('PACKAGED_CLOSURE_MISMATCH')
    (output/'base-manifest.json').write_bytes(base_raw)
    manifest={**base,'protocol':'imortal-analysis-bootstrap-build-input-image-v1','files':rows,
        'input_sha256':pins,'inherited_base_input_sha256':base['input_sha256'],'base_manifest_sha256':plan['manifest_sha256'],
        'base_image_sha256':plan['image_sha256'],'analysis_bootstrap_roles':{
            role:{'path':target,'sha256':rows[target]['sha256'],'diagnostic_build_input_only':True}for role,(_,target)in ROLES.items()},
        'startup_object_paths':object_paths,'production_entrypoint':None,'active_plan_modified':False,
        'complete_runtime_accepted':False,'full_identifier_obfuscation':False,'release_approved':False,
        'production_ready':False,'live_signing_enabled':False,'credential_enrollment_enabled':False}
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    report={'title':'I_Mortal bootstrap image exact build-input readback','scope':'unsigned uninstalled packaging; not runtime wiring or release admission',
        'image_sha256':hashlib.sha256(new_image).hexdigest(),'manifest_sha256':reader.sha(reader.read(output/'manifest.json')),
        'source_sha256':pins,'base_files_preserved':1157,'files_verified':1159,'launchers_added':2,'startup_objects_packaged':26,
        'two_builds_identical':True,'two_readbacks_verified':True,'base_image_unchanged':True,'active_plan_modified':False,
        'launchers_recompiled':False,'candidate_code_executed':False,'candidate_loader_invoked':False,
        'production_host_linked':False,'independent_approval':False,'all_five_platforms_accepted':False,
        'full_identifier_obfuscation':False,'production_ready':False,'live_signing_enabled':False,'credential_enrollment_enabled':False,
        'production_keys_accessed':False,'cloud_resources_modified':False,'protected_trading_model_modified':False}
    with (output/'build-review.json').open('x')as stream:json.dump(report,stream,indent=2);stream.write('\n')
    return report

if __name__=='__main__':
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    result=build(parser.parse_args().output)
    print('I_Mortal candidate packaged: 1159 files, identical builds and two exact readbacks; production DENY.')
