"""I_Mortal operator-only single-module immutable candidate refresh; no deployment."""
import argparse, hashlib, importlib.util, json, os, subprocess, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = 'artifacts/I_Mortal-inspection-runtime-image-20261104'
BASE_MANIFEST = 'c323b425fbfb5dc68c43c503607464ae23e47fcbf639e723c11deb158c75f9b9'
BASE_IMAGE = 'fbf5ba58790a49fe865191f23a7c03ba8c1ea6afc9b96560ff0b84056952c2f4'
QUALIFICATION = 'artifacts/I_Mortal-inspected-answer-snapshot-20261104/linux-transformed'
SOURCE = 'components/local-trading-agent/src/bankr-conversation.mjs'
TARGET = 'roots/node/opt/imortal-receiver/' + SOURCE
ARCHIVE = 'build-inputs/native/staged-replay-decision-v1-core.a'
MODULES = ('staged_admission_claim_v1', 'staged_receipt_v1', 'staged_decision_v1', 'staged_replay_client_v1', 'staged_replay_decision_v1')


def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    output = parser.parse_args().output.absolute()
    assert os.name == 'posix' and os.geteuid() != 0
    assert output.parent.resolve() == output.parent and output.is_relative_to(ROOT/'artifacts') and not output.exists()
    helper = ROOT/'tools/release-hardening/assemble_receiver_roots.py'
    spec = importlib.util.spec_from_file_location('immutable_image_helpers', helper)
    b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
    inputs = {}

    def pin(name, expected=None):
        raw = b.read(ROOT/name); digest = b.sha(raw)
        assert expected is None or digest == expected, name
        assert name not in inputs or inputs[name] == digest, name
        inputs[name] = digest
        return raw

    def run(args):
        return subprocess.run(args, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, close_fds=True,
                              capture_output=True, check=True, timeout=300, umask=0o022)

    manifest = json.loads(pin(BASE+'/manifest.json', BASE_MANIFEST))
    image = pin(BASE+'/receiver-roots.squashfs', BASE_IMAGE)
    assert len(manifest['files']) == 1157 and manifest['production_entrypoint'] is None
    assert all(manifest[k] is False for k in ('production_ready', 'live_signing_enabled', 'release_approved', 'full_identifier_obfuscation'))
    # Only this intentionally changed input may differ; all other source pins stay exact.
    old_inputs = dict(manifest['input_sha256'])
    for name, expected in old_inputs.items():
        if name != SOURCE: pin(name, expected)
    assert SOURCE in old_inputs and b.sha(b.read(ROOT/SOURCE)) != old_inputs[SOURCE]
    qualification = json.loads(pin(QUALIFICATION+'/verification.json'))
    assert qualification['checks'] == {'tests': 183, 'pass': 183, 'fail': 0, 'skipped': 0}
    for name, expected in qualification['source_sha256'].items(): pin(name, expected)
    transformed = pin(QUALIFICATION+'/candidate/'+SOURCE, qualification['transformed_sha256'][SOURCE])
    assert b.sha(transformed) != manifest['files'][TARGET]['sha256']
    for path in (Path(__file__), helper): pin(path.relative_to(ROOT).as_posix())
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='I_Mortal-inspection-image-') as directory:
        tmp = Path(directory); old = tmp/'old.squashfs'; old.write_bytes(image)
        unpacked = tmp/'unpacked'
        run(['/usr/bin/unsquashfs', '-no-progress', '-processors', '1', '-no-xattrs', '-d', str(unpacked), str(old)])
        b.tree(unpacked, manifest['files'], manifest['empty_directories'])
        replacement = tmp/'inspection.mjs'; replacement.write_bytes(transformed)
        entries = {name: (unpacked/name, row['sha256']) for name, row in manifest['files'].items()}
        entries[TARGET] = (replacement, b.sha(transformed))
        staged = tmp/'staged'; rows = b.stage(entries, staged, manifest['empty_directories'])
        changed = [name for name in rows if rows[name] != manifest['files'][name]]
        assert changed == [TARGET]
        # Rebuild both native archives independently; keep the exact previous archive bytes.
        base = ROOT/'components/tee-secret-runtime'; rebuilt = []
        flags = ['-I'+str(base), '-std=c11', '-O2', '-g0', '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-fanalyzer', '-fPIC', '-fvisibility=hidden', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3', '-ffile-prefix-map='+str(base)+'=/src']
        for i in range(2):
            work = tmp/str(i); work.mkdir(); objects = []
            for module in MODULES:
                obj = work/(module+'.o')
                run(['/usr/bin/cc', *flags, '-c', str(base/(module+'.c')), '-o', str(obj)])
                objects.append(str(obj))
            archive = work/'replay.a'; run(['/usr/bin/ar', 'rcsD', str(archive), *objects]); rebuilt.append(b.read(archive))
        native = b.read(unpacked/ARCHIVE)
        assert rebuilt[0] == rebuilt[1] == native
        images = [output/'receiver-roots.squashfs', tmp/'second.squashfs']
        for path in images:
            run(['/usr/bin/mksquashfs', str(staged), str(path), '-noappend', '-all-root', '-root-mode', '0555', '-no-xattrs', '-no-exports', '-comp', 'xz', '-processors', '1', '-mkfs-time', '0', '-all-time', '0', '-no-progress'])
        assert b.read(images[0]) == b.read(images[1])
        for i, path in enumerate(images):
            dest = tmp/('readback-'+str(i))
            run(['/usr/bin/unsquashfs', '-no-progress', '-processors', '1', '-no-xattrs', '-d', str(dest), str(path)])
            b.tree(dest, rows, manifest['empty_directories'])
            assert b.read(dest/TARGET) == transformed and b.read(dest/ARCHIVE) == native
        for name, expected in inputs.items(): b.pinned(ROOT/name, expected)
        updated = dict(manifest, files=rows, input_sha256=inputs)
        (output/'manifest.json').write_text(json.dumps(updated, indent=2)+'\n')
        review = dict(title='I_Mortal inspected answer immutable candidate refresh', files_verified=1157,
                      unchanged_files_verified=1156, changed_files=changed, two_archives_identical=True,
                      two_images_identical=True, two_full_readbacks_verified=True, native_archive_sha256=b.sha(native),
                      image_sha256=b.sha(b.read(images[0])), manifest_sha256=b.sha(b.read(output/'manifest.json')),
                      input_sha256=inputs, transformed_inspection_checks=183, native_archive_bytes_preserved=True,
                      native_runtime_tests_repeated=False, production_entrypoint=None, production_launcher_linked=False,
                      all_five_platforms_accepted=False, full_identifier_obfuscation=False,
                      production_ready=False, live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(review, indent=2)+'\n')
        print('I_Mortal immutable candidate refreshed: 1,157 files verified; one transformed module replaced; production DENY.')


if __name__ == '__main__':
    main()
