"""I_Mortal operator-only single-module immutable candidate refresh; no deployment."""
import argparse, hashlib, importlib.util, json, os, subprocess, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = 'artifacts/I_Mortal-replay-build-input-image-20261103-r7'
BASE_MANIFEST = '86393872dfbc25411af841f237f754b7c0402193632b7e42b63132df44a20b1b'
BASE_IMAGE = 'ff240ff23064265c761dbe28245b1c937a1dd510f93f9a6e480cb489f2da2997'
QUALIFICATION = 'artifacts/I_Mortal-inspection-time-20261104/linux-transformed'
SOURCE = 'components/local-trading-agent/src/model-content-inspection.mjs'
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
    assert qualification['checks'] == {'tests': 180, 'pass': 180, 'fail': 0, 'skipped': 0}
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
        review = dict(title='I_Mortal inspection module immutable candidate refresh', files_verified=1157,
                      unchanged_files_verified=1156, changed_files=changed, two_archives_identical=True,
                      two_images_identical=True, two_full_readbacks_verified=True, native_archive_sha256=b.sha(native),
                      image_sha256=b.sha(b.read(images[0])), manifest_sha256=b.sha(b.read(output/'manifest.json')),
                      input_sha256=inputs, transformed_inspection_checks=180, native_archive_bytes_preserved=True,
                      native_runtime_tests_repeated=False, production_entrypoint=None, production_launcher_linked=False,
                      all_five_platforms_accepted=False, full_identifier_obfuscation=False,
                      production_ready=False, live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(review, indent=2)+'\n')
        print('I_Mortal immutable candidate refreshed: 1,157 files verified; one transformed module replaced; production DENY.')


if __name__ == '__main__':
    main()
