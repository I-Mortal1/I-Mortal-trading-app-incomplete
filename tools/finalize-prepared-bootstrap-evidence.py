"""I_Mortal operator-only pair-evidence registration; never release approval."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAIR = 'artifacts/I_Mortal-replay-pair-preflight-20261103-r6'


def load(name):
    return json.loads((ROOT/name).read_text(encoding='utf-8-sig'))


def save(name, value):
    (ROOT/name).write_text(json.dumps(value, indent=2)+'\n', encoding='utf-8')


def main():
    names = [PAIR+'/operator-'+host+'.json' for host in ('windows', 'linux')]
    reports = [load(name) for name in names]
    for report in reports:
        assert report['tests_passed'] == 26 and report['tests_skipped'] == 0
        assert report['candidate_pair_integrity_consistent'] is True
        assert report['production_ready'] is False and report['live_signing_enabled'] is False
        assert report['production_installation_allowed'] is False
    assert reports[0]['input_sha256'] == reports[1]['input_sha256']
    assert reports[0]['checker_source_sha256'] == reports[1]['checker_source_sha256']
    for name, value in dict(reports[0]['input_sha256'], **reports[0]['checker_source_sha256']).items():
        assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == value
    matrix_path = 'deployment/production-completion/receiver-role-lifecycle.matrix.json'
    matrix = load(matrix_path)
    for row in matrix['platforms'].values():
        for name in names:
            row['evidence'][name] = hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
        assert len(row['evidence']) <= 32 and row['completion_claimed'] is False
    save(matrix_path, matrix)
    pending_path = 'deployment/production-completion/I_Mortal-replay-runtime-installation.pending.json'
    pending = load(pending_path)
    pending.update(pair_evidence=names, pair_inputs_match_on_both_operator_hosts=True)
    assert pending['production_installation_allowed'] is False and pending['production_entrypoint'] is None
    save(pending_path, pending)
    progress_path = 'deployment/production-completion/progress.json'
    progress = load(progress_path)
    progress.update(latest_prepared_replay_bootstrap='artifacts/I_Mortal-replay-prepared-bootstrap-20261103/review.json',
        prepared_replay_bootstrap_software_tested=True,
        prepared_replay_bootstrap_production_installed=False)
    assert progress['production_ready'] is False and progress['model_modifications_permitted'] is False
    save(progress_path, progress)
    print(json.dumps({'pair_evidence_registered': True, 'tests_per_operator_host': 26,
                      'production_ready': False, 'live_signing_enabled': False}))


if __name__ == '__main__':
    main()
