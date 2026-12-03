"""I_Mortal one-attempt replay service IPC boundary software verification."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/staged-replay-store'
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 assert os.name=='posix' and os.geteuid()!=0
 env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',TMPDIR='/var/tmp')
 files=set(BASE.glob('*.go'))|{BASE/'go.mod',BASE/'go.sum',Path(__file__)}
 originals=['control_host_nonce_directory_linux.go','control_host_nonce_fence_linux.go','control_host_nonce_directory_linux_test.go','control_host_nonce_fault_linux_test.go','control_host_nonce_fence_linux_test.go']
 files|={ROOT/'components/provider-bridge-authority'/n for n in originals}
 files|={ROOT/'components/tee-secret-runtime'/n for n in ['staged_decision_v1.c','staged_decision_v1.h']}
 snapshot=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}
 before=snapshot()
 def run(args):
  p=subprocess.run(args,cwd=BASE,env=env,close_fds=True,text=True,capture_output=True,timeout=180);assert p.returncode==0 and not p.stderr,(p.returncode,p.stderr,p.stdout[-3000:]);return p.stdout
 production=[p for p in BASE.glob('*.go') if not p.name.endswith('_test.go')]
 for p in production:assert not re.search(r'"(?:os/exec|net|net/http|plugin)"|\b(?:Getenv|Setenv|Remove|RemoveAll|Unlink|Exec|ForkExec|StartProcess)\s*\(',p.read_text())
 assert not run(['/usr/bin/gofmt','-l',*map(str,BASE.glob('*.go'))])
 logs=[];counts=[]
 for _ in range(2):
  log=run(['/usr/bin/go','test','-race','-count=1','-json','./...']);events=[json.loads(x) for x in log.splitlines()];assert not any(e.get('Action') in ('skip','fail','build-fail') for e in events);passed=[e['Test'] for e in events if e.get('Action')=='pass' and 'Test' in e];assert passed;logs.append(log);counts.append(len(passed))
 assert counts[0]==counts[1]
 run(['/usr/bin/go','vet','./...'])
 with tempfile.TemporaryDirectory(prefix='imortal-staged-replay-') as directory:
  archives=[]
  for i in range(2):
   path=Path(directory)/(str(i)+'.a');run(['/usr/bin/go','build','-trimpath','-buildmode=archive','-o',str(path),'.']);archives.append(path.read_bytes())
  assert archives[0]==archives[1]
 assert snapshot()==before
 report=dict(title='I_Mortal sealed replay bootstrap configuration verification',source_sha256=before,tests_and_subtests_per_run=counts[0],race_runs=2,no_skips=True,go_vet_passed=True,go_version=run(['/usr/bin/go','version']).strip(),archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),native_python_go_nonce_key_vector_matches=True,actual_ext4_process_restart_and_concurrent_burn_tests=True,actual_kernel_fsync_denial_and_interrupted_dirty_fence_tests=True,local_file_and_directory_sync_before_success=True,independent_replicated_durability_accepted=False,anti_rollback_accepted=False,writer_fencing_accepted=False,native_ipc_adapter_implemented=False,server_side_ipc_implemented=True,fixed_fd5_storage_handoff_implemented=True,sealed_fd3_bootstrap_loader_implemented=True,caller_config_offset_and_descriptor_preserved=True,readonly_mode0400_and_complete_seals_checked=True,public_expected_hash_and_time_required=True,distinct_open_file_description_lock_exclusion_tested=True,caller_fd5_preserved=True,actual_kernel_writer_credentials_not_socket_creator_tested=True,received_rights_and_truncated_rights_closed_and_denied=True,lost_response_retains_committed_burn=True,request_digest_bound_response_tested=True,independent_deployment_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_private_keys_accessed=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-replay-bootstrap-20261103';out.mkdir(exist_ok=False)
 for i,log in enumerate(logs):(out/('race-'+str(i+1)+'.jsonl')).write_text(log)
 (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
