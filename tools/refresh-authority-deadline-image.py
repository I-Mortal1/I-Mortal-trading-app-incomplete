"""I_Mortal fixed deadline-library native image candidate; never installation."""
import argparse,contextlib,hashlib,importlib.util,io,json,re
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
BASE='artifacts/I_Mortal-native-companion-image-20261105-review-r2'
BASE_IMAGE='bd3cf56ea0cf3bec84fccd1aa8bb37e3545e80dcf630d4eca1702a9d09250bf3'
BASE_MANIFEST='70ce385d4eaa550edafb5cbbe2302ab73b0e683865be8519efc3fb95fe0cb5a6'
LIBRARY='tools/refresh-replay-native-companion.py'
LIBRARY_SHA256='1c8b4bc4a1d7e494f2cd37ecab34bc30878e0274ec1f5e924c551d9f182d82e5'
AUTHORITY='artifacts/I_Mortal-authority-deadline-20261105-review/archives'
PREFIX='components/provider-bridge-authority/'
CHANGED=tuple(PREFIX+n for n in ('control_host_approval_network.go','control_host_network_frame.go',
 'execution_ipc_approval_network.go','network.go','registry_network.go'))
ADDED=PREFIX+'network_deadline.go'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def validate_revision(previous,authority):
 """Exact public source delta; no discovery-based expansion or authority grant."""
 valid=lambda d:type(d) is dict and 1<=len(d)<=2048 and all(type(n) is str and type(h) is str and re.fullmatch('[0-9a-f]{64}',h) for n,h in d.items())
 if not valid(previous) or not valid(authority):raise ValueError('PUBLIC_SOURCE_HASH_MAPS_REQUIRED')
 changed={n for n in set(authority)&set(previous) if authority[n]!=previous[n]}
 if changed!=set(CHANGED) or set(authority)-set(previous)!={ADDED}:
  raise ValueError('EXACT_DEADLINE_SOURCE_REVISION_REQUIRED')
 return {n:authority[n] for n in (*CHANGED,ADDED)}

def build(relative):
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 source=Path(__file__).read_bytes();library=ROOT/LIBRARY
 if sha(library.read_bytes())!=LIBRARY_SHA256:raise ValueError('PINNED_NATIVE_BUILDER_REQUIRED')
 previous=json.loads((ROOT/BASE/'manifest.json').read_bytes())
 if sha((ROOT/BASE/'manifest.json').read_bytes())!=BASE_MANIFEST:raise ValueError('PINNED_NATIVE_BASE_REQUIRED')
 authority=json.loads((ROOT/AUTHORITY/'review.json').read_bytes())
 files=authority['targets']['linux-amd64']['first_party_files']
 qualified=validate_revision(previous['input_sha256'],{n:item['sha256'] for n,item in files.items()})
 spec=importlib.util.spec_from_file_location('I_Mortal_deadline_image_library',library)
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 if sha(library.read_bytes())!=LIBRARY_SHA256:raise ValueError('NATIVE_BUILDER_CHANGED_DURING_LOAD')
 # Fixed review revision only. No CLI input can select base, library or sources.
 module.BASE=BASE;module.BASE_IMAGE=BASE_IMAGE;module.BASE_MANIFEST=BASE_MANIFEST
 module.AUTHORITY_REVIEW=AUTHORITY+'/review.json'
 module.AUTHORITY_ARCHIVE=AUTHORITY+'/linux-amd64.review-only.a'
 module.DRIFT=CHANGED
 with contextlib.redirect_stdout(io.StringIO()):module.build(relative)
 output=ROOT/relative
 # Preserve the library-stage manifest/report verbatim. New final candidate
 # records additionally bind this exact wrapper; no old evidence is rewritten.
 manifest=json.loads((output/'manifest.json').read_bytes())
 if Path(__file__).read_bytes()!=source or sha(library.read_bytes())!=LIBRARY_SHA256:raise ValueError('PRODUCER_CHANGED_DURING_BUILD')
 manifest['input_sha256'][Path(__file__).relative_to(ROOT).as_posix()]=sha(source)
 final_manifest=output/'deadline-manifest.json'
 with final_manifest.open('x') as f:json.dump(manifest,f,indent=2);f.write('\n')
 stage=json.loads((output/'build-review.json').read_bytes())
 if (stage['files_verified']!=1157 or stage['unchanged_files_verified']!=1156
     or not stage['two_images_identical'] or not stage['two_full_readbacks_verified']
     or stage['production_ready'] is not False or stage['software_private_signing_fixtures_run'] is not False):
  raise ValueError('COMPLETE_DISABLED_NATIVE_READBACK_REQUIRED')
 report=dict(stage,title='I_Mortal deadline-qualified native image candidate',
  manifest_sha256=sha(final_manifest.read_bytes()),input_sha256=manifest['input_sha256'],
  fixed_revision_source_sha256=qualified,added_first_party_sources=[ADDED],
  library_stage_manifest_sha256=sha((output/'manifest.json').read_bytes()),
  library_stage_report_sha256=sha((output/'build-review.json').read_bytes()),
  original_runtime_candidates_modified=False,selected_for_canonical_rollout=False,
  producer_library_sha256=LIBRARY_SHA256,installed=False)
 with (output/'deadline-build-review.json').open('x') as f:json.dump(report,f,indent=2);f.write('\n')
 print(json.dumps({k:report[k] for k in ('files_verified','unchanged_files_verified','public_transport_cases','public_persistent_reservations','production_ready')}))

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output-directory',required=True)
 build(parser.parse_args().output_directory)
