"""I_Mortal offline replay candidate-pair integrity preflight, never authorization."""
import hashlib,json,os,stat
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[2]
PLANS=('deployment/production-completion/I_Mortal-replay-build-input.pending.json','deployment/production-completion/I_Mortal-replay-go-closure.pending.json')
class Denied(ValueError):pass
def validate(root,plans=PLANS):
 root=Path(root).resolve();pins={}
 def path(name):
  if type(name)is not str or not name or len(name)>2048 or any(ord(c)<32 or ord(c)==127 for c in name) or '\\'in name or ':'in name:raise Denied('PUBLIC_RELATIVE_PATH_REQUIRED')
  p=PurePosixPath(name)
  if p.is_absolute() or str(p)!=name or '..'in p.parts or p.parts[0]not in ('artifacts','components','tools','scripts','deployment') or any(s.lower()in('.git','credentials','secrets','private-review','protected security','id_rsa','id_ed25519')or s.lower().startswith('.env')or s.lower().endswith(('.key','.p12','.pfx'))for s in p.parts):raise Denied('PUBLIC_RELATIVE_PATH_REQUIRED')
  result=root/name
  if result.resolve()!=result:raise Denied('CANONICAL_FILE_REQUIRED')
  return result
 def read(name,expected=None,maximum=128*1024*1024):
  p=path(name);s=p.stat()
  if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>maximum:raise Denied('BOUNDED_REGULAR_FILE_REQUIRED')
  fd=os.open(p,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0))
  try:
   opened=os.fstat(fd)
   cross=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_nlink,x.st_mode)
   if not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1 or opened.st_size>maximum or cross(s)!=cross(opened):raise Denied('OPENED_INPUT_IDENTITY_MISMATCH')
   with os.fdopen(os.dup(fd),'rb')as stream:raw=stream.read(maximum+1)
   after=p.stat();identity=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns,x.st_nlink,x.st_mode)
   cross=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_nlink,x.st_mode)
   if len(raw)!=s.st_size or cross(s)!=cross(opened) or identity(opened)!=identity(os.fstat(fd)) or identity(s)!=identity(after) or p.resolve()!=p:raise Denied('INPUT_CHANGED')
  finally:os.close(fd)
  h=hashlib.sha256(raw).hexdigest()
  if expected is not None and h!=expected or name in pins and pins[name]!=h:raise Denied('INPUT_HASH_MISMATCH')
  pins[name]=h;return raw
 def exact_hash(h):
  return type(h)is str and len(h)==64 and all(c in '0123456789abcdef'for c in h)
 def pairs(items):
  d={}
  for k,v in items:
   if k in d:raise Denied('DUPLICATE_FIELD')
   d[k]=v
  return d
 def document(name,expected=None):
  try:d=json.loads(read(name,expected,2*1024*1024).decode('utf-8-sig'),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(Denied('NONFINITE_JSON')))
  except (UnicodeError,json.JSONDecodeError)as e:raise Denied('JSON_REQUIRED')from e
  if type(d)is not dict:raise Denied('OBJECT_REQUIRED')
  return d
 def disabled(d):
  if any(d.get(k)is not False for k in ('production_ready','live_signing_enabled','full_identifier_obfuscation')) or d.get('production_entrypoint')is not None:raise Denied('DISABLED_BUILD_INPUTS_ONLY')
 def hashes(d):
  if type(d)is not dict or not 1<=len(d)<=2048:raise Denied('SOURCE_PINS_REQUIRED')
  for n,h in d.items():
   if type(h)is not str or len(h)!=64 or any(c not in '0123456789abcdef'for c in h):raise Denied('EXACT_HASH_REQUIRED')
   read(n,h)
 def files(d,expected):
  rows=d.get('files')
  if type(rows)is not dict or len(rows)!=expected:raise Denied('EXACT_FILE_COUNT_REQUIRED')
  for n,row in rows.items():
   path('artifacts/'+n)
   if type(row)is not dict or type(row.get('size'))is not int or row['size']<0 or type(row.get('mode'))is not int or row['mode']not in (0o444,0o555) or type(row.get('sha256'))is not str or len(row['sha256'])!=64 or any(c not in '0123456789abcdef'for c in row['sha256']):raise Denied('EXACT_FILE_METADATA_REQUIRED')
  return rows
 if type(plans)is not tuple or len(plans)!=2:raise Denied('EXACT_PAIR_REQUIRED')
 loaded=[]
 for n in plans:
  plan=document(n);disabled(plan)
  for key in ('candidate','manifest','software_evidence'):
   if type(plan.get(key))is not str or not plan[key].startswith('artifacts/'):raise Denied('ARTIFACT_REQUIRED')
  if not exact_hash(plan.get('image_sha256')) or not exact_hash(plan.get('manifest_sha256')):raise Denied('PINNED_ARTIFACT_HASHES_REQUIRED')
  read(plan['candidate'],plan.get('image_sha256'));manifest=document(plan['manifest'],plan.get('manifest_sha256'));disabled(manifest);review=document(plan['software_evidence']);disabled(review)
  if review.get('image_sha256')!=plan.get('image_sha256') or review.get('manifest_sha256')!=plan.get('manifest_sha256'):raise Denied('REPORT_ARTIFACT_BINDING_REQUIRED')
  hashes(manifest.get('input_sha256'));hashes(review.get('input_sha256'));loaded.append((plan,manifest,review))
 native,native_manifest,native_review=loaded[0];go,go_manifest,go_review=loaded[1]
 if native_manifest.get('protocol')!='imortal-receiver-multi-root-candidate-v1' or go_manifest.get('protocol')!='imortal-staged-replay-go-build-input-v1' or go_manifest.get('target')!='linux-amd64-v1-cgo0':raise Denied('EXACT_PROTOCOL_TARGET_REQUIRED')
 if type(native_review.get('files_verified'))is not int or native_review['files_verified']!=1157 or type(go_review.get('package_archives'))is not int or go_review['package_archives']!=97:raise Denied('REPORT_FILE_COUNTS_REQUIRED')
 native_files=files(native_manifest,1157);go_files=files(go_manifest,97)
 role=native_manifest.get('required_roles',{}).get('native_staged_replay_build_archive',{});name=role.get('path')
 if name!='build-inputs/native/staged-replay-decision-v1-core.a' or native_files[name]['sha256']!=role.get('sha256') or role.get('sha256')!=native.get('native_archive_sha256') or role.get('sha256')!=native_review.get('native_archive_sha256'):raise Denied('NATIVE_ARCHIVE_BINDING_REQUIRED')
 packages=go_manifest.get('packages')
 if type(packages)is not dict or len(packages)!=97 or go_manifest.get('compiler_intrinsics')!=['unsafe']:raise Denied('GO_CLOSURE_REQUIRED')
 for name,row in packages.items():
  file='build-inputs/go/linux-amd64/'+name+'.a'
  if file not in go_files or type(row)is not dict or row.get('sha256')!=go_files[file]['sha256']:raise Denied('GO_ARCHIVE_BINDING_REQUIRED')
  imports=row.get('imports')
  if type(imports)is not list or len(imports)>256 or any(type(s)is not str or s not in packages and s!='unsafe'for s in imports) or len(set(imports))!=len(imports):raise Denied('GO_IMPORT_CLOSURE_REQUIRED')
 first='imortal.local/staged-replay-store'
 if first not in packages or 'golang.org/x/sys/unix'not in packages or packages[first]['sha256']!=go_review.get('first_party_archive_sha256'):raise Denied('GO_SERVICE_BINDING_REQUIRED')
 if any(native_review.get(k)is not True for k in ('two_archives_identical','two_images_identical','two_full_readbacks_verified')) or any(go_review.get(k)is not True for k in ('all_dependency_archives_reproducible','two_images_identical','two_full_readbacks_verified','go_module_verify_passed','ambient_go_environment_disabled','workspace_overrides_disabled')):raise Denied('REPEATABLE_BUILD_EVIDENCE_REQUIRED')
 if native_review.get('production_launcher_linked')is not False or go_review.get('production_service_executable_packaged')is not False:raise Denied('NO_PRODUCTION_EXECUTABLE_APPROVAL')
 shared=set(native_manifest['input_sha256'])&set(go_manifest['input_sha256'])
 if not shared:raise Denied('SHARED_INPUT_BINDING_REQUIRED')
 for n in shared:
  if native_manifest['input_sha256'][n]!=go_manifest['input_sha256'][n]:raise Denied('SHARED_INPUT_MISMATCH')
 for n,h in list(pins.items()):read(n,h)
 return dict(title='I_Mortal replay candidate pair offline integrity preflight',input_sha256=pins,native_files=1157,go_archive_files=97,shared_source_inputs=len(shared),source_inputs_snapshot_stable=True,candidate_pair_integrity_consistent=True,external_toolchain_provenance_revalidated=False,production_installation_allowed=False,independent_service_deployment_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
if __name__=='__main__':
 out=ROOT/'artifacts/I_Mortal-replay-pair-preflight-20261103-r3';sources=[Path(__file__),Path(__file__).with_name('test_replay_pair_preflight.py')];before={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()for p in sources};result=validate(ROOT);assert before=={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()for p in sources};result['checker_source_sha256']=before;out.mkdir(exist_ok=False);(out/'review.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items()if k!='input_sha256'}))
