"""TEST ONLY child: no listeners, provider key input, wallet key or shell."""
import base64,json,os,socket,sys,time
from pathlib import Path
root=Path(__file__).resolve().parents[3]
package=Path(sys.argv[2]).resolve()
if len(sys.argv)!=4:raise SystemExit('EXPLICIT_REGISTRY_FIXTURE_CORE_REQUIRED')
core=Path(sys.argv[3])
if not core.is_absolute() or core.resolve()!=core:raise SystemExit('CANONICAL_REGISTRY_FIXTURE_CORE_REQUIRED')
sys.path[:0]=[str(package),str(core)]
from registry_ipc import RegistryIPCExchange
from signed_registry import SignedExecutionKeyRegistry
from imortal_custody.common import CustodyDenied
if package.name=='package':
 import registry_ipc,signed_registry,signed_claims,guarded_hsm
 assert all(Path(m.__file__).resolve().parent==package and m.__file__.endswith('.so') for m in (registry_ipc,signed_registry,signed_claims,guarded_hsm))
 import imortal_custody.common as common
 assert Path(common.__file__).resolve().is_relative_to(core) and common.__file__.endswith('.so')
print('REGISTRY_IPC_FIXTURE_READY',flush=True)
exchange=None
try:
 config=json.loads(base64.b64decode(sys.argv[1]));os.set_inheritable(3,False)
 channel=socket.socket(fileno=3)
 exchange=RegistryIPCExchange(channel=channel,peer_pid=config['peer_pid'],peer_uid=os.geteuid(),creator_pid=config['peer_pid'],creator_uid=os.geteuid())
 client=SignedExecutionKeyRegistry(account_ref='a'*64,key_fingerprint='b'*64,key_version=config['version'],algorithm='EC_SIGN_P256_SHA256',policy_digest='c'*64,client_binding_digest=config['binding'],hardware_profiles=frozenset({'fixture-hardware'}),registry_public_der=base64.b64decode(config['registry_public']),current_trust_public_der=base64.b64decode(config['trust_public']),registry_epoch=1,trust_epoch=2,minimum_revision=1,exchange=exchange,clock=lambda:1000,monotonic=time.monotonic)
 record=client.resolve_execution_key('a'*64,'b'*64)
 assert client.accounts_for_key('b'*64)==['a'*64] and client.is_system_identity('b'*64) is False
 assert client.is_current_execution_key(record,1000) is True
 print('DUAL_SIGNED_REGISTRY_NATIVE_IPC_TLS_VERIFIED',flush=True)
except CustodyDenied:
 print('REGISTRY_IPC_FIXTURE_DENIED',flush=True)
 raise SystemExit(1)
finally:
 if exchange is not None:exchange.close()
