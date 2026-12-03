"""I_Mortal READ-ONLY OPERATOR preflight, never an app/model harness or approval.

Fixed public source scopes only. No shell/network/env, code import from selected
providers, private material, compilation, cloud access, state mutation or fallback.
Source pattern matching is a review aid, not language parsing or runtime proof.
"""
import hashlib,json,os,re,stat,sys
from pathlib import Path

PLAN='deployment/production-completion/I_Mortal-production-admission-source-plan.pending.json'
SCOPES={'native_control_adapter':('components/tee-secret-runtime','.c','imortal_control_host_v2_enroll'),
 'authentication_request_journal_v2':('components/native-device-session-server','.cs','IAuthenticationRequestJournalV2'),
 'authentication_request_sql_connector_v2':('components/native-device-session-server','.cs','IAuthenticationRequestSqlBrokerChannelV2'),
 'authentication_current_snapshot_reader_v2':('components/native-device-session-server','.cs','IAuthenticationCurrentSnapshotReaderV2'),
 'authentication_sql_admission_v2':('components/native-device-session-server','.cs','IAuthenticationSqlBrokerAdmissionV2'),
 'authentication_sql_native_backend_v2':('components/native-device-session-server','.cs','IAuthenticationSqlNativeBackendV2')}
STAGED_SCOPE='components/I_Mortal-production-admission-candidates'

ENROLLMENT_PROVIDERS=tuple('I_Mortal_control_enrollment_'+name for name in (
 'capture','current','retire','configuration','clock','message_current','registry_admitted',
 'identity','adopt','adoption_current','principal_current','publisher_current'))

def provider_candidate(relative):
 name=Path(relative).name.lower()
 return not name.startswith('test') and not any(label in name for label in ('fixture','mock','diagnostic','sample'))

FALSE_FLAGS=('managed_host_admission_bridge_accepted','independent_services_enrolled','native_runtime_and_channel_accepted',
 'browser_bridge_accepted','source_selection_is_runtime_authority','build_allowed','production_ready','live_signing_enabled')

def document(raw):
 def pairs(items):
  out={}
  for key,value in items:
   if key in out:raise ValueError()
   out[key]=value
  return out
 return json.loads(raw,object_pairs_hook=pairs)

def read(root,relative,limit):
 # This operator helper is not a generic file reader, even for local callers.
 # Reject selectors before filesystem observation/open, not merely after read.
 if type(relative) is not str or type(limit) is not int or not 0<limit<=2*1024*1024:raise ValueError()
 selected=Path(relative)
 if (selected.is_absolute() or selected.as_posix()!=relative or '..' in selected.parts
  or not re.fullmatch('[A-Za-z0-9_./-]+',relative)):raise ValueError()
 fixed=relative in (PLAN,'components/tee-secret-runtime/tests/control_host_v2_fixture_adapter.c')
 direct=any(selected.parent.as_posix()==scope and selected.suffix==extension for scope,extension,_ in SCOPES.values())
 staged=selected.parent.as_posix()==STAGED_SCOPE and selected.suffix=='.cs'
 if not fixed and not direct and not staged:raise ValueError()
 path=root/relative
 if path.resolve(strict=True)!=path or not path.is_file() or path.is_symlink():raise ValueError()
 before=path.stat()
 if before.st_nlink!=1 or not 0<=before.st_size<=limit:raise ValueError()
 flags=os.O_RDONLY|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_CLOEXEC',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0)
 fd=os.open(path,flags)
 try:
  opened=os.fstat(fd)
  attrs=lambda value:(value.st_ino,value.st_dev,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
  # Windows path and descriptor APIs can report different ctime semantics.
  # Compare identity/size/mtime across APIs; retain ctime stability WITHIN each.
  identity=lambda value:(value.st_ino,value.st_dev,value.st_size,value.st_mtime_ns)
  if(not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1 or identity(opened)!=identity(before)
    or path.resolve(strict=True)!=path):raise ValueError()
  with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(limit+1)
  if attrs(os.fstat(fd))!=attrs(opened) or attrs(path.stat())!=attrs(before) or len(raw)!=opened.st_size or path.resolve(strict=True)!=path:raise ValueError()
  return raw
 finally:os.close(fd)

def definitions(raw,symbol,extension):
 # Conservative diagnostics only; a positive pattern is not an approved provider.
 text=raw.decode('utf-8')
 text=re.sub(r'@"(?:""|[^"])*"|\$?"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\r\n]*','',text,flags=re.S)
 if extension=='.c':return re.findall(r'(?m)^\s*int\s+('+re.escape(symbol)+r')\s*\([^;{}]*\)\s*\{',text)
 return re.findall(r'\bclass\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\([^;{}]*\))?\s*:[^;{}]*\b'+re.escape(symbol)+r'\b',text)

def inspect(root):
 result={'title':'I_Mortal production admission source preflight','scope':'fixed-public-source-selection-only',
  'plan_consistent':False,'source_bindings_complete':False,'blockers':[],
  'completion_allowed':False,'build_allowed':False,'production_ready':False,'live_signing_enabled':False}
 try:
  root=Path(root).resolve(strict=True);raw=read(root,PLAN,65536);plan=document(raw)
  if(set(plan)!={'title','protocol','selected_production_bindings','hardware_device_acceptance',*FALSE_FLAGS}
   or plan['title']!='I_Mortal production admission source selection'
   or plan['protocol']!='imortal-production-admission-source-selection-v1'
   or any(plan[field] is not False for field in FALSE_FLAGS)
   or type(plan['hardware_device_acceptance']) is not dict
   or set(plan['hardware_device_acceptance'])!={'windows','linux','android','ios','macos'}
   or any(value is not False for value in plan['hardware_device_acceptance'].values())
   or type(plan['selected_production_bindings']) is not dict or set(plan['selected_production_bindings'])!=set(SCOPES)):raise ValueError()
  pins={PLAN:hashlib.sha256(raw).hexdigest()};rows=[];inventories={};native_sources={}
  for role,(scope,extension,symbol) in SCOPES.items():
   found=[]
   paths=sorted((root/scope).glob('*'+extension))
   if len(paths)>256:raise ValueError()
   inventory=tuple(path.relative_to(root).as_posix() for path in paths)
   key=(scope,extension)
   if key in inventories and inventories[key]!=inventory:raise ValueError()
   inventories[key]=inventory
   for path in paths:
    name=path.relative_to(root).as_posix();source=read(root,name,2*1024*1024);pin=hashlib.sha256(source).hexdigest()
    # Several roles inspect the same directory. Never replace the earlier pin
    # with a later version while retaining decisions about the earlier bytes.
    if name in pins and pins[name]!=pin:raise ValueError()
    pins[name]=pin
    if role=='native_control_adapter':native_sources[name]=source
    for definition in definitions(source,symbol,extension):found.append({'source':name,'definition':definition})
   selected=plan['selected_production_bindings'][role];selected_matches=False
   if selected is not None:
    if(type(selected) is not dict or set(selected)!={'source','sha256','definition'} or any(type(v) is not str for v in selected.values())):raise ValueError()
    # Exact direct source scope: never tests, artifacts, plugins or caller paths.
    path=Path(selected['source'])
    if(path.as_posix()!=selected['source'] or path.parent.as_posix()!=scope or path.suffix!=extension
      or path.name.lower().startswith('test') or any(label in path.name.lower() for label in ('fixture','mock','diagnostic','sample'))
      or not re.fullmatch('[a-f0-9]{64}',selected['sha256'])):raise ValueError()
    selected_matches=selected['sha256']==pins.get(selected['source']) and {'source':selected['source'],'definition':selected['definition']} in found
   if not selected_matches:result['blockers'].append(role+':PRODUCTION_SOURCE_BINDING_REQUIRED')
   rows.append({'role':role,'required_symbol_or_interface':symbol,'reviewed_direct_source_files':len(paths),
    'diagnostic_definition_candidates':found,'selected_source_matches':selected_matches})
  # Review-only closure: recognizing the entry definition is not evidence that
  # its mandatory compiled provider ports exist. Never count fixture filenames.
  provider_rows=[]
  for symbol in ENROLLMENT_PROVIDERS:
   found=[{'source':name,'definition':definition}
    for name,source in native_sources.items() if provider_candidate(name)
    for definition in definitions(source,symbol,'.c')]
   provider_rows.append({'required_symbol':symbol,'diagnostic_definition_candidates':found,
    'exactly_one_direct_definition':len(found)==1})
  providers_complete=all(row['exactly_one_direct_definition'] for row in provider_rows)
  if not providers_complete:result['blockers'].append('NATIVE_ENROLLMENT_PROVIDER_DEFINITIONS_REQUIRED')
  # Inventory separately, never select/move/load staged candidate code. The
  # production selector above retains its original strict direct source scope.
  staged_paths=sorted((root/STAGED_SCOPE).glob('*.cs'))
  if len(staged_paths)>32:raise ValueError()
  inventories[(STAGED_SCOPE,'.cs')]=tuple(path.relative_to(root).as_posix() for path in staged_paths)
  staged_sources={}
  for path in staged_paths:
   name=path.relative_to(root).as_posix();source=read(root,name,2*1024*1024)
   pins[name]=hashlib.sha256(source).hexdigest();staged_sources[name]=source
  staged_candidates={role:[{'source':name,'definition':definition}
   for name,source in staged_sources.items() if provider_candidate(name)
   for definition in definitions(source,symbol,'.cs')]
   for role,(_,extension,symbol) in SCOPES.items() if extension=='.cs'}
  staged_channels=[{'source':name,'definition':definition}
   for name,source in staged_sources.items() if provider_candidate(name)
   for definition in definitions(source,'I_MortalEnrolledPublicChannel','.cs')]
  fixture='components/tee-secret-runtime/tests/control_host_v2_fixture_adapter.c'
  fixture_raw=read(root,fixture,2*1024*1024);pins[fixture]=hashlib.sha256(fixture_raw).hexdigest()
  result.update(plan_consistent=True,source_bindings_complete=providers_complete and all(row['selected_source_matches'] for row in rows),
   native_enrollment_provider_definitions=provider_rows,
   native_enrollment_provider_definition_patterns_complete=providers_complete,
   unselected_staged_client_candidates=staged_candidates,
   unselected_staged_native_channel_candidates=staged_channels,
   staged_candidates_are_production_bindings=False,
   bindings=rows,test_only_control_adapter_definitions=len(definitions(fixture_raw,'imortal_control_host_v2_enroll','.c')),
   source_input_sha256=pins,pattern_diagnostics_are_compilation_or_attestation=False,
   independent_service_runtime_acceptance=False)
  result['blockers']+=['MANAGED_HOST_ADMISSION_BRIDGE_UNACCEPTED','INDEPENDENT_SERVICE_ENROLLMENT_REQUIRED',
   'NATIVE_RUNTIME_CHANNEL_AND_FIVE_PLATFORM_ACCEPTANCE_REQUIRED']
  for name,pin in pins.items():
   if hashlib.sha256(read(root,name,2*1024*1024)).hexdigest()!=pin:raise ValueError()
  # Re-reading old pins cannot detect newly introduced source candidates.
  # Review-only consistency: this is not an atomic filesystem snapshot or
  # point-of-use admission. Production still requires immutable measured input.
  for (scope,extension),inventory in inventories.items():
   current=sorted((root/scope).glob('*'+extension))
   if len(current)>256 or tuple(path.relative_to(root).as_posix() for path in current)!=inventory:raise ValueError()
 except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError):
  result.update(plan_consistent=False,source_bindings_complete=False,blockers=['ADMISSION_PREFLIGHT_INPUT_INVALID'])
 return result

if __name__=='__main__':
 if len(sys.argv)!=1:raise SystemExit('NO_ARGUMENTS_SUPPORTED')
 result=inspect(Path(__file__).resolve().parents[1]);print(json.dumps(result,indent=2))
 raise SystemExit(0 if result['plan_consistent'] and not result['blockers'] else 1)
