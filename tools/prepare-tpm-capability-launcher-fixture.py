"""Build an explicit temporary SOFTWARE launcher fixture as a non-root user."""
import hashlib,json,os,shutil,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];GO=ROOT/'components/tee-channel'
if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
work=Path(tempfile.mkdtemp(prefix='imortal-launcher-pin-capability-',dir='/var/tmp'));work.chmod(0o700)
env={**os.environ,'GOCACHE':'/var/tmp/imortal-go-cache','GOMODCACHE':'/home/i_mortal/go/pkg/mod','GOPROXY':'off','GOSUMDB':'off','GOENV':'off','GOTOOLCHAIN':'local'}
subprocess.run(['/usr/bin/go','test','-c','-trimpath','-buildvcs=false','-o',str(work/'launcher-test')],cwd=GO,env=env,check=True)
for name in ['writable','hardlink','user-owned']:shutil.copyfile(work/'launcher-test',work/name);(work/name).chmod(0o555)
os.link(work/'hardlink',work/'hardlink-alias')
(work/'launcher-test').chmod(0o555);(work/'writable').chmod(0o777)
pins={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(GO.rglob('*.go'))+[GO/'go.mod',GO/'go.sum']}
(work/'fixture-source.json').write_text(json.dumps({'go_sources':pins,'compiler_sha256':hashlib.sha256(Path('/usr/bin/go').resolve().read_bytes()).hexdigest(),'binary_sha256':hashlib.sha256((work/'launcher-test').read_bytes()).hexdigest()},indent=2)+'\n')
print(work)
