"""I_Mortal operator-only evidence registration; no deployment or authorization."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = 'artifacts/I_Mortal-replay-build-input-image-20261103-r4'
GO = 'artifacts/I_Mortal-replay-go-closure-20261103-r8'
PREPARED = 'artifacts/I_Mortal-replay-prepared-bootstrap-20261103'
PAIR = 'artifacts/I_Mortal-replay-pair-preflight-20261103-r6'


def load(name):
    return json.loads((ROOT/name).read_text(encoding='utf-8-sig'))


def save(name, value):
    (ROOT/name).write_text(json.dumps(value, indent=2)+'\n', encoding='utf-8')


def digest(name):
    return hashlib.sha256((ROOT/name).read_bytes()).hexdigest()


def main():
    native, go, prepared = [load(p+'/build-review.json') if p != PREPARED else load(p+'/review.json') for p in (NATIVE, GO, PREPARED)]
    for report in (native, go, prepared):
        assert report['production_ready'] is False and report['live_signing_enabled'] is False
    assert prepared['no_skips'] and prepared['prepared_bootstrap_cases'] == 19
    assert native['two_full_readbacks_verified'] and go['two_full_readbacks_verified']
    for directory, report, image in ((NATIVE, native, 'receiver-roots.squashfs'), (GO, go, 'service-build-inputs.squashfs')):
        assert digest(directory+'/'+image) == report['image_sha256']
        assert digest(directory+'/manifest.json') == report['manifest_sha256']
    for name, directory, report, image in (
        ('I_Mortal-replay-build-input.pending.json', NATIVE, native, 'receiver-roots.squashfs'),
        ('I_Mortal-replay-go-closure.pending.json', GO, go, 'service-build-inputs.squashfs')):
        path = 'deployment/production-completion/'+name
        plan = load(path)
        assert plan['production_ready'] is False and plan['production_entrypoint'] is None
        plan.update(candidate=directory+'/'+image, image_sha256=report['image_sha256'],
                    manifest=directory+'/manifest.json', manifest_sha256=report['manifest_sha256'],
                    software_evidence=directory+'/build-review.json')
        save(path, plan)
    bundle_path = 'components/tee-secret-runtime/I_Mortal-lifecycle-bootstrap.source-pins.json'
    bundle = load(bundle_path)
    assert len(bundle['files']) == 30
    for name in ('directory_linux.go', 'ipc_linux.go', 'ipc_linux_test.go'):
        source = 'components/staged-replay-store/'+name
        assert source in bundle['files']
        bundle['files'][source] = digest(source)
    save(bundle_path, bundle)
    policy_path = 'deployment/production-completion/platform-completion-policy.json'
    policy = load(policy_path)
    feature = policy['features']['receiver-role-lifecycle']
    control = 'staged_replay_prepared_bootstrap_fixed_descriptor_composition'
    check = 'staged_replay_prepared_revocation_expiry_and_burn_cases'
    if control not in feature['controls']:
        feature['controls'].append(control)
    if check not in feature['checks']:
        feature['checks'].append(check)
    assert len(feature['controls']) <= 64 and len(feature['checks']) <= 64
    save(policy_path, policy)
    matrix_path = 'deployment/production-completion/receiver-role-lifecycle.matrix.json'
    matrix = load(matrix_path)
    evidence = [PREPARED+'/review.json', GO+'/build-review.json', GO+'/manifest.json',
                NATIVE+'/build-review.json', NATIVE+'/manifest.json']
    for number in (0, 1):
        for kind in ('native', 'composition'):
            evidence.append(NATIVE+'/readback-'+str(number)+'-'+kind+'/review.json')
    for platform, row in matrix['platforms'].items():
        row['implementation'][bundle_path] = digest(bundle_path)
        row['controls'][control] = 'implemented'
        row['checks'][check] = 'passed' if platform == 'linux' else 'pending'
        for name in evidence:
            row['evidence'][name] = digest(name)
        assert len(row['evidence']) <= 32
    save(matrix_path, matrix)
    pending = load('deployment/production-completion/I_Mortal-replay-runtime-installation.pending.json')
    pending.update(prepared_fixed_descriptor_bootstrap_composition_implemented=True,
                   prepared_bootstrap_evidence=PREPARED+'/review.json',
                   pair_inputs_match_on_both_operator_hosts=False)
    save('deployment/production-completion/I_Mortal-replay-runtime-installation.pending.json', pending)
    save('deployment/production-completion/I_Mortal-replay-prepared-bootstrap.pending.json', {
        'title': 'I_Mortal prepared replay bootstrap pending production acceptance',
        'software_evidence': PREPARED+'/review.json',
        'fixed_fd3_configuration_fd4_socket_fd5_storage_composed': True,
        'mandatory_independent_currentness_callback': True,
        'production_entrypoint_installed': False,
        'independent_currentness_service_accepted': False,
        'native_factory_integration_accepted': False,
        'replicated_storage_accepted': False,
        'platform_acceptance': {p: False for p in ('windows', 'linux', 'android', 'ios', 'macos')},
        'browser_acceptance': False, 'full_identifier_obfuscation': False,
        'production_ready': False, 'live_signing_enabled': False,
    })
    (ROOT/PAIR).mkdir(exist_ok=False)
    print(json.dumps({'evidence_registered': True, 'pair_preflight_required': True,
                      'production_ready': False, 'live_signing_enabled': False}))


if __name__ == '__main__':
    main()
