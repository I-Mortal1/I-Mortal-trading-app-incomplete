"""Owned inherited TPM transport lifecycle software fixtures, never enrollment."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];GO=ROOT/'components/tee-channel'
p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);out=p.parse_args().output.absolute()
if os.geteuid()==0 or out.exists() or out.parent.resolve()!=out.parent or not out.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_OUTPUT_REQUIRED')
paths=list(GO.glob('*.go'))+[GO/'go.mod',GO/'go.sum',GO/'README.md',Path(__file__).resolve()]
def snapshot():
 pins={}
 for path in paths:
  if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise RuntimeError('REGULAR_SOURCE_REQUIRED')
  pins[path.relative_to(ROOT).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
 return pins
pins=snapshot();out.mkdir(mode=0o700)
env={'PATH':'/usr/bin:/bin','HOME':os.environ['HOME'],'LC_ALL':'C','GOCACHE':'/var/tmp/imortal-go-cache','GOMODCACHE':'/home/i_mortal/go/pkg/mod','GOPROXY':'off','GOSUMDB':'off','GOENV':'off','GOTOOLCHAIN':'local'}
names=None
for run in range(2):
 result=subprocess.run(['/usr/bin/go','test','-race','-count=1','-json','-run','TestTPMCapability','./...'],cwd=GO,env=env,capture_output=True,text=True,timeout=60)
 (out/f'race-{run}.jsonl').write_text(result.stdout+result.stderr)
 events=[json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
 passed=sorted(e['Test'] for e in events if e.get('Action')=='pass' and 'Test' in e)
 if result.returncode or len(passed)<11 or any(e.get('Action')=='fail' or e.get('Action')=='skip' and 'Test' in e for e in events):raise RuntimeError('CAPABILITY_TEST_FAILURE')
 if names is not None and names!=passed:raise RuntimeError('TEST_DRIFT')
 names=passed
if pins!=snapshot():raise RuntimeError('SOURCE_DRIFT')
report={'scope':'owned-inherited-tpm-capability-software-fixtures','source_sha256':pins,'named_test_results_per_run':len(names),'test_names':names,'race_runs':2,'hardware_used':False,'descriptor_producer_deployed':False,'device_admission_service_deployed':False,'production_host_integrated':False,'full_identifier_obfuscation':False,'production_ready':False,'live_signing_enabled':False}
(out/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'named_test_results_per_run':len(names),'race_runs':2,'production_ready':False}))
