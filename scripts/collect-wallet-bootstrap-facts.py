"""Fixed read-only guest observations; never attests, enrolls or activates."""
import importlib.util
import json
from pathlib import Path
import shlex
import argparse

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('wallet_inventory', root / 'scripts/inspect-wallet-runtime.py')
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)
guest = '''import json,os,platform,stat,subprocess,sys
from pathlib import Path
def info(name):
 p=Path(name)
 try:
  s=p.stat()
  return dict(exists=True,readable=os.access(p,os.R_OK),writable=os.access(p,os.W_OK),mode=oct(stat.S_IMODE(s.st_mode)),uid=s.st_uid,gid=s.st_gid,character_device=stat.S_ISCHR(s.st_mode))
 except FileNotFoundError:return dict(exists=False)
units={}
for unit in ('imortal-custody.service','imortal-tee-channel.service','imortal-root-authority.service','imortal-checkpoint.service','imortal-record-key-release.service','imortal-public-web.service'):
 r=subprocess.run(['systemctl','show',unit,'--property=LoadState,ActiveState,SubState','--no-pager'],capture_output=True,text=True,timeout=8)
 units[unit]=dict(line.split('=',1) for line in r.stdout.splitlines() if '=' in line)
candidate_root=Path('/opt/imortal-candidates');can_list=os.access(candidate_root,os.R_OK|os.X_OK)
print(json.dumps(dict(scope='guest-reported-read-only-bootstrap-observations',python_abi=f'{sys.version_info.major}.{sys.version_info.minor}',architecture=platform.machine(),uid=os.geteuid(),paths={name:info(name) for name in ('/dev/tpmrm0','/dev/sev-guest','/sys/kernel/security/ima/ascii_runtime_measurements','/sys/kernel/security/tpm0/binary_bios_measurements','/opt/imortal-candidates')},units=units,candidate_inventory_access='readable' if can_list else 'denied',candidate_directories=[p.name for p in candidate_root.iterdir() if p.is_dir()] if can_list else None,hardware_attestation_verified=False,production_authorized=False)))
'''
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--privileged',action='store_true',help='Fixed read-only guest inventory through sudo -n; never application execution.')
    parser.add_argument('--output',type=Path,help='Fresh canonical artifact file; existing evidence is never overwritten.')
    args=parser.parse_args()
    path=(args.output or root / ('artifacts/activation-2026-10-28/guest-bootstrap-facts-v2-privileged.json' if args.privileged else 'artifacts/activation-2026-10-28/guest-bootstrap-facts-v2.json')).absolute()
    if path.exists() or path.resolve()!=path or root/'artifacts' not in path.parents or not path.parent.is_dir():
        raise SystemExit('FRESH_CANONICAL_WORKSPACE_ARTIFACT_REQUIRED')
    result = inventory.query(['compute','ssh',inventory.VM,'--zone='+inventory.ZONE,'--tunnel-through-iap',
                              '--command='+('sudo -n ' if args.privileged else '')+'python3 -c '+shlex.quote(guest)])
    if (type(result) is not dict or result.get('scope') != 'guest-reported-read-only-bootstrap-observations'
            or result.get('hardware_attestation_verified') is not False or result.get('production_authorized') is not False
            or result.get('candidate_inventory_access') not in ('readable','denied')
            or result.get('candidate_inventory_access')=='denied' and result.get('candidate_directories') is not None
            or result.get('candidate_inventory_access')=='readable' and type(result.get('candidate_directories')) is not list):
        raise SystemExit('UNEXPECTED_GUEST_OBSERVATION')
    with path.open('x') as output:
        output.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
