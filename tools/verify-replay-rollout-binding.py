"""I_Mortal operator-only rollout binding checks; no deployment or enrollment."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
OUTPUT=ROOT/'artifacts/I_Mortal-authority-refresh-rollout-20261103'


def main():
    sources=[Path(__file__),ROOT/'scripts/prepare-authority-rollout.py',
        ROOT/'scripts/test_prepare_authority_rollout.py',
        ROOT/'tools/release-hardening/replay_pair_preflight.py',
        ROOT/'tools/release-hardening/test_replay_pair_preflight.py',
        ROOT/'deployment/production-completion/render_host_containment.py',
        ROOT/'deployment/production-completion/test_host_containment.py',
        ROOT/'tools/verify-host-review-startup-denial.py',
        ROOT/'scripts/inspect-authority-public-state.py',ROOT/'scripts/google-cloud.sh']
    snapshot=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    before=snapshot()
    suite=unittest.defaultTestLoader.discover(str(ROOT/'scripts'),pattern='test_prepare_authority_rollout.py')
    stream=io.StringIO();tests=unittest.TextTestRunner(stream=stream,verbosity=1).run(suite)
    if not (tests.wasSuccessful() and tests.testsRun==87 and not tests.skipped):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    spec=importlib.util.spec_from_file_location('imortal_live_rollout_binding',ROOT/'scripts/prepare-authority-rollout.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    result=module.prepare(ROOT,'artifacts/I_Mortal-authority-public-refresh-20261103/public-inventory.json',
        'artifacts/authority-next-stage-20261031/wallet-runtime.json')
    if not (before==snapshot()):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['production_ready'] is False and result['automatic_deployment_allowed'] is False):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['runtime_and_policy_independently_approved'] is False):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['hsm_public_reference_report_and_archive_bindings_reverified'] is True):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['hsm_current_trust_or_parser_compatibility_accepted'] is False):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['host_review_sources_and_exact_unit_bytes_reverified'] is True):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['host_staged_runtime_compatibility_accepted'] is False):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['replay_public_descriptor_preparation_evidence_reverified'] is True):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['replay_live_pinned_preparation_evidence_reverified'] is True):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['process_specific_handoff_layout_and_sources_reverified'] is True):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    if not (result['receiver_factories_admit_replay_fd12'] is False):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    result.update(title='I_Mortal current public inventory-bound rollout preflight',
        operator_host='windows' if os.name=='nt' else 'linux',
        tests_passed=tests.testsRun,tests_skipped=len(tests.skipped),
        source_sha256=before,public_cloud_observations_reused_from='2026-11-03',
        guest_runtime_observations_reused_from='2026-10-31',
        fresh_cloud_or_guest_observation=False,
        cloud_or_guest_queries_performed_by_this_verifier=False,
        current_turn_public_cloud_snapshot_supplied=False,
        guest_runtime_refreshed=False,all_five_platforms_accepted=False,
        full_identifier_obfuscation=False)
    target=OUTPUT/('operator-'+result['operator_host']+'.json')
    if not (OUTPUT.is_dir() and not target.exists()):
        raise RuntimeError('I_Mortal_ROLLOUT_BINDING_VALIDATION_FAILED')
    target.write_text(json.dumps(result,indent=2)+'\n')
    (OUTPUT/('tests-'+result['operator_host']+'.txt')).write_text(stream.getvalue())
    print(json.dumps({k:v for k,v in result.items() if k not in ('input_sha256','source_sha256')}))


if __name__=='__main__':main()
