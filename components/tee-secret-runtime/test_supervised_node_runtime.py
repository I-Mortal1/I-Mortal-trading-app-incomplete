"""Public-only strict native config decoder checks; no runtime admission."""
import hashlib,json,os,subprocess,tempfile,uuid
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    assert os.geteuid()!=0
    sources=['projection_wait.c','projection_startup.c','receiver_projection_bootstrap.c','receiver_principal_factory.c','receiver_principal.c','receiver_node_relay.c','receiver_control_client.c','receiver_control_client_codec.c','receiver_control.c','receiver_control_codec.c','receiver_export.c','receiver_challenge.c','receiver_stream.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_lease.c','receiver_result_ipc.c','receiver_result.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','registry_receipt.c','runtime_guard.c','control_startup.c','control_bootstrap_input.c','control_bootstrap.c','receiver_role_group.c','provider_group.c']
    names=sources+['receiver_role_group.h','provider_group.h','provider_spawn.h','control_startup.h','projection_startup.h','projection_wait.h','receiver_projection_bootstrap.h','control_bootstrap_input.h','control_bootstrap.h','receiver_principal.h','receiver_control.h','receiver_result.h','provider_admission.h','registry_receipt.h','runtime_guard.h','tests/test_supervised_node_runtime.c','test_supervised_node_runtime.py','supervised_principal_fixture.py','supervised_node_driver_fixture.mjs']
    snapshot=lambda:{n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    def run(args):
        r=subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=60)
        if r.returncode or r.stderr or r.stdout:raise RuntimeError('CONTROL_BOOTSTRAP_CHECK_FAILED:'+repr(args[-4:])+':'+r.stderr[-6500:])
    keys=[ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo) for _ in range(3)]+[ec.derive_private_key(42,ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)]
    data=bytearray(2416);data[:8]=b'IMCF0001';data[8:12]=(12000).to_bytes(4,'big');data[16:48]=bytes([99])*32
    claim=bytearray(352);claim[:8]=(1000).to_bytes(8,'big');claim[8:16]=claim[:8]
    for start,value in [(16,12),(48,13),(80,1),(112,2),(144,3),(176,4),(208,5),(256,6),(288,8),(320,9)]:claim[start:start+32]=bytes([value])*32
    request=json.dumps(dict(model='fixture',privacy='private',purpose='conversation',messages=[dict(role='system',content='Fixture policy'),dict(role='user',content='Fixture request')]),separators=(',',':'))
    command=json.dumps(dict(protocol='imortal-model-completion-command-v1',request=request,requestDigest=hashlib.sha256(request.encode()).hexdigest(),requestId='07070707-0707-0707-0707-070707070707'),separators=(',',':'))
    claim[208:240]=hashlib.sha256(command.encode()).digest()
    claim[240:256]=uuid.UUID('07070707-0707-0707-0707-070707070707').bytes;data[48:400]=claim
    for i in range(5):
        offset=400+i*96
        for at,value in [(0,1),(4,1 if i==2 else 2),(8,100),(12,101+i),(16,1000),(20,1000),(24,1000),(28,1000)]:data[offset+at:offset+at+4]=value.to_bytes(4,'big')
        data[offset+32:offset+40]=(9).to_bytes(8,'big');data[offset+40:offset+48]=(100+i).to_bytes(8,'big');data[offset+48:offset+80]=claim[48:80]
    for i in range(2):
        offset=880+i*144;data[offset:offset+4]=(i+1).to_bytes(4,'big');data[offset+8:offset+16]=(1).to_bytes(8,'big');data[offset+16:offset+48]=hashlib.sha256(keys[i]).digest();data[offset+48:offset+139]=keys[i]
    for i,name in enumerate(['result','model-principal']):
        offset=1168+i*624;version=('projects/fixture/locations/global/keyRings/fixture/cryptoKeys/'+name+'/cryptoKeyVersions/1').encode();data[offset:offset+91]=keys[i+2];data[offset+96:offset+98]=len(version).to_bytes(2,'big');data[offset+98:offset+98+len(version)]=version
    with tempfile.TemporaryDirectory(prefix='imortal-control-bootstrap-') as tmp:
        work=Path(tmp);public=work/'public.bin';public.write_bytes(data);exe=work/'tests'
        run(['cc',*flags,'-fanalyzer',*sources,'tests/test_supervised_node_runtime.c','-lcrypto','-Wl,--wrap=recvmsg','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(exe)])
        candidate=ROOT/'artifacts/receiver-node-driver-20261102/linux';inventory=json.loads((candidate/'review.json').read_text());inventory_hash=hashlib.sha256((candidate/'review.json').read_bytes()).hexdigest()
        node_hash=hashlib.sha256(Path('/usr/bin/node').read_bytes()).hexdigest()
        def check_driver():
            raw=(candidate/'model-receiver-native-driver.mjs').read_bytes()
            assert len(raw)==inventory['transformed_bytes'] and hashlib.sha256(raw).hexdigest()==inventory['transformed_sha256']
            assert hashlib.sha256((ROOT/inventory['source']).read_bytes()).hexdigest()==inventory['source_sha256']
            assert hashlib.sha256((ROOT/inventory['test']).read_bytes()).hexdigest()==inventory['test_sha256']
            assert inventory['imports']==['node:stream','node:util']
            assert hashlib.sha256((candidate/'review.json').read_bytes()).hexdigest()==inventory_hash
            assert hashlib.sha256(Path('/usr/bin/node').read_bytes()).hexdigest()==node_hash
        check_driver()
        for profile,driver in [('source',ROOT/'components/local-trading-agent/src/model-receiver-native-driver.mjs'),('transformed',candidate/'model-receiver-native-driver.mjs')]:
            for _ in range(2):
                for case in range(4):run([str(exe),str(public),str(case),str(BASE/'supervised_principal_fixture.py'),str(BASE/'supervised_node_driver_fixture.mjs'),str(driver)])
        check_driver()
        archives=[]
        for i in range(2):
            obj=work/'control_startup.o';archive=work/(str(i)+'.a');run(['cc',*flags,'-c','control_startup.c','-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);run(['ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1]
    assert pins==snapshot();out=ROOT/'artifacts/supervised-node-runtime-20261102';out.mkdir(exist_ok=True)
    (out/'control-startup.review-only.a').write_bytes(archives[0])
    report=dict(node_elf_sha256=hashlib.sha256(Path('/usr/bin/node').read_bytes()).hexdigest(),transformed_driver_sha256=hashlib.sha256((candidate/'model-receiver-native-driver.mjs').read_bytes()).hexdigest(),standalone_driver_source_and_transformation_rechecked=True,driver_inventory_sha256=inventory_hash,real_clone3_pidfd_supervision=True,node_is_test_stub=False,actual_node_runtime=True,actual_guarded_native_relay=True,node_child_reaped=True,source_and_transformed_driver_tested=True,node_restricted_read_write_spawn_and_dynamic_code_checks=True,node_environment_empty=True,os_sandbox_acceptance=False,actual_compiled_principal_role=True,encrypted_storage_and_signer_are_test_fixtures=True,guardian_ports_are_test_stubs=True,full_live_three_role_runtime_accepted=False,scope='real-node-driver-native-relay-compiled-principal-and-control-software-only',source_sha256=pins,scenario_cases_per_run=4,runs=2,runtime_profiles=2,total_scenario_cases=16,shared_deadline_before_after_guard_tested=False,prior_entry_deadline_evidence="artifacts/control-entry-startup-20261102/review.json",node_scope_binding_and_transport_denial_tested=True,signature_admission_not_claimed=True,signed_projection_factory_only_test=True,actual_guarded_projection_signature_verification=True,original_proof_missing_or_invalid_never_adopted=True,prior_signature_denial_evidence="artifacts/supervised-principal-runtime-20261102/review.json",held_channel_evidence="artifacts/principal-bootstrap-held-channel-20261102/review.json",kernel_socket_profiles_checked=True,sealed_fd9_digest_and_policy_checked=True,post_callback_revalidation_tested=False,actual_canonical_p256_public_key_validation=True,distinct_four_signers_required=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,sealed_fd9_reader_software_integrated=True,actual_control_host_accepted=False,kernel_profiles_and_independent_enrollment_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
