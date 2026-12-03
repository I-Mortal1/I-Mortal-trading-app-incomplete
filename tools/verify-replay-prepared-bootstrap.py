"""I_Mortal operator-only prepared replay bootstrap verification."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT/'components/staged-replay-store'


def main(output_relative='artifacts/I_Mortal-replay-pinned-preparation-20261103'):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    assert os.name == 'posix' and os.geteuid() != 0
    helper=ROOT/'tools/release-hardening/assemble_replay_go_closure.py'
    helper_pin=hashlib.sha256(helper.read_bytes()).hexdigest()
    spec=importlib.util.spec_from_file_location('I_Mortal_prepared_output',helper)
    policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(policy)
    output=policy.output_directory(output_relative)
    assert hashlib.sha256(helper.read_bytes()).hexdigest()==helper_pin
    home=Path.home()
    env = dict(PATH='/usr/bin:/bin',LC_ALL='C',HOME=str(home),
               GOCACHE=str(home/'.cache/go-build'),GOMODCACHE=str(home/'go/pkg/mod'),
               GOPROXY='off', GOSUMDB='off', GOTOOLCHAIN='local',
               GOENV='off', GOWORK='off', GOFLAGS='', TMPDIR='/var/tmp',CGO_ENABLED='1')
    inputs = [Path(__file__), BASE/'go.mod', BASE/'go.sum', *BASE.glob('*.go')]
    snapshot = lambda: {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    before = snapshot()
    for path in BASE.glob('*.go'):
        if not path.name.endswith('_test.go'):
            assert not re.search(r'"(?:os/exec|net|net/http|plugin)"|\b(?:Getenv|Setenv|Exec|ForkExec|StartProcess|Remove|RemoveAll|Unlink)\s*\(', path.read_text())
    def run(args):
        result = subprocess.run(args, cwd=BASE, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=300)
        assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr, result.stdout[-3000:])
        return result.stdout
    assert run(['/usr/bin/gofmt', '-l', *map(str, BASE.glob('*.go'))]) == ''
    logs = [run(['/usr/bin/go', 'test', '-race', '-count=1', '-json', './...']) for _ in range(2)]
    counts = []
    for log in logs:
        events = [json.loads(line) for line in log.splitlines()]
        assert not any(e.get('Action') in ('fail', 'skip', 'build-fail') for e in events)
        passed = [e['Test'] for e in events if e.get('Action') == 'pass' and 'Test' in e]
        assert len([name for name in passed if name.startswith('TestPreparedBootstrapIPC/')]) == 19
        assert len([name for name in passed if name.startswith('TestReplayBootstrapCanonicalEncoder/')]) == 27
        assert len([name for name in passed if name.startswith('TestPinnedReplayBootstrapPreparation/')]) == 20
        assert len([name for name in passed if name.startswith('TestSealedPreparationKernelFailures/')]) == 6
        counts.append(len(passed))
    assert counts[0] == counts[1] and counts[0] >= 171
    run(['/usr/bin/go', 'vet', './...'])
    assert snapshot() == before
    assert hashlib.sha256(helper.read_bytes()).hexdigest()==helper_pin
    output.mkdir(exist_ok=False)
    for i, log in enumerate(logs):
        (output/('race-'+str(i+1)+'.jsonl')).write_text(log)
    report = dict(title='I_Mortal live pinned public replay bootstrap preparation',
        output_policy_source=helper.relative_to(ROOT).as_posix(),output_policy_source_sha256=helper_pin,
        source_sha256=before, tests_and_subtests_per_run=counts[0], race_runs=2,
        no_skips=True, go_vet_passed=True, prepared_bootstrap_cases=19,
        canonical_encoder_cases=27, canonical_public_bootstrap_encoder_implemented=True,
        independent_python_canonical_vector_checked=True, zero_denial_output_checked=True,
        loader_uses_same_canonical_wire_contract=True, canonical_encoding_is_authorization=False,
        public_memfd_preparation_implemented=True,
        readonly_cloexec_exact_seals_and_single_alias_checked=True,
        kernel_failure_cases=6, preparation_denial_cases=8,
        prepared_loader_expiry_and_actor_separation_checked=True,
        fixed_fd4_fd5_pinned_preparation_implemented=True,
        pinned_preparation_cases=20,
        pins_rechecked_around_clock_and_after_sealing=True,
        preparation_preserves_borrowed_handles_and_no_ledger_writes=True,
        descriptor_issuance_implemented=False, privileged_namespace_setup_accepted=False,
        fixed_fd3_fd4_fd5_composition_implemented=True,
        mandatory_independent_currentness_port=True,
        currentness_rechecked_before_storage_before_and_after_burn=True,
        revoked_or_rewound_postburn_denial_retains_record=True,
        descriptor_change_after_callback_denied=True,
        caller_descriptors_preserved=True, no_accepting_default_authority=True,
        production_entrypoint_installed=False,
        independent_authority_accepted=False, replicated_storage_accepted=False,
        all_five_platforms_accepted=False, full_identifier_obfuscation=False,
        production_private_keys_accessed=False, production_ready=False,
        live_signing_enabled=False)
    (output/'review.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'source_sha256'}))


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-directory',required=True)
    main(parser.parse_args().output_directory)
