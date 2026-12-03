"""Link-only ABI diagnostic from selected native archives; NEVER execute it."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]
sys.path.insert(0, str(ROOT/'deployment/production-completion'))
import check_native_evidence as evidence

MEMBERS = {
    'worker': {'runtime_guard.o','filesystem_guard.o','ed25519_core.o','sealed_store.o','sealed_lifecycle.o','worker.o'},
    'core': {'runtime_guard.o','ed25519_core.o'},
    'store': {'sealed_store.o','sealed_lifecycle.o'},
    'filesystem': {'filesystem_guard.o'},
    'receipts': {'registry_receipt.o','registry_codec.o','registry_adapter.o'},
    'ipc': {'registry_ipc.o'},
}


SYMBOLS = (
    'imortal_ed25519_worker_run_protected', 'imortal_ed25519_worker_run_recovered',
    'imortal_runtime_guard_init', 'imortal_filesystem_guard',
    'imortal_registry_adapter_init', 'imortal_registry_worker_callback',
    'imortal_registry_ipc_init', 'imortal_registry_ipc_exchange',
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    output = parser.parse_args().output.absolute()
    if (os.name != 'posix' or os.geteuid() == 0 or output.exists()
            or output.parent.resolve() != output.parent
            or not output.is_relative_to(ROOT/'artifacts') or output == ROOT/'artifacts'):
        raise SystemExit('FRESH_PRIVATE_NONROOT_ARTIFACT_REQUIRED')
    output.mkdir(mode=0o700)
    sha = lambda raw: hashlib.sha256(raw).hexdigest()
    script_pin = sha(Path(__file__).read_bytes())
    try:
        before = evidence.verify(ROOT)
        inputs = before['input_sha256']
        plan = evidence.document(evidence.public_read(ROOT, evidence.PLAN))
        profiles = plan['component_profiles']
        reports = {role: evidence.document(evidence.public_read(ROOT, row['report'])) for role, row in profiles.items()}
        copied = {}
        with tempfile.TemporaryDirectory(prefix='imortal-native-link-', dir='/var/tmp') as temporary:
            work = Path(temporary)
            env = {'PATH':'/usr/bin:/bin', 'LC_ALL':'C', 'TMPDIR':temporary}
            def run(args):
                return subprocess.run(args, env=env, cwd=work, capture_output=True, text=True, timeout=60, check=True)
            def copy_input(name, destination):
                raw = evidence.public_read(ROOT, name)
                if name not in inputs or sha(raw) != inputs[name]:
                    raise ValueError('CURRENT_PINNED_INPUT_REQUIRED')
                destination.write_bytes(raw)
                destination.chmod(0o400)
                copied[name] = sha(raw)
            archives = []
            member_inputs = {}
            def check_members(role, path):
                actual = run(['/usr/bin/ar','t',str(path)]).stdout.splitlines()
                if len(actual) != len(MEMBERS[role]) or set(actual) != MEMBERS[role]:
                    raise ValueError('EXACT_PRODUCTION_ARCHIVE_MEMBERS_REQUIRED')
                member_inputs[role] = actual
            for role in ('worker','core','store','filesystem','receipts'):
                name = str(Path(profiles[role]['report']).parent/evidence.ROLES[role][1])
                target = work/(role+'.a')
                copy_input(name, target)
                check_members(role, target)
                archives.append(str(target))
            name = str(Path(profiles['transport']['report']).parent/'imortal-registry-ipc.a')
            copy_input(name, work/'ipc.a');check_members('ipc', work/'ipc.a');archives.append(str(work/'ipc.a'))
            # Go archives remain in the separate supervised process. They are
            # neither C objects nor a way to run the C guard inside Go threads.
            headers = work/'include';headers.mkdir(mode=0o700)
            pending = ['worker.h','runtime_guard.h','filesystem_guard.h','registry_adapter.h','registry_ipc.h']
            seen = set()
            while pending:
                name = pending.pop()
                if name in seen:continue
                if not re.fullmatch(r'[a-z_][a-z0-9_]*\.h', name) or name.startswith('test_'):
                    raise ValueError('PUBLIC_ABI_HEADER_REQUIRED')
                path = 'components/tee-secret-runtime/'+name
                copy_input(path, headers/name);seen.add(name)
                pending.extend(re.findall(r'^\s*#\s*include\s*"([^"]+)"', (headers/name).read_text(), re.M))
            source = ('/* Link-only diagnostic. No provider, authority or signer main. */\n'
                      '#include "worker.h"\n#include "runtime_guard.h"\n#include "filesystem_guard.h"\n'
                      '#include "registry_adapter.h"\n#include "registry_ipc.h"\n'
                      'static void (*volatile entries[])(void)={\n' +
                      ',\n'.join('(void (*)(void))'+symbol for symbol in SYMBOLS) +
                      '\n};\nint main(void){for(unsigned i=0;i<sizeof(entries)/sizeof(entries[0]);++i)'
                      '{if(!entries[i])return 77;}return 77;}\n')
            probe_source = work/'link-probe.c';probe_source.write_text(source)
            (output/'link-probe.source.txt').write_text(source)
            cc = Path('/usr/bin/cc').resolve(strict=True)
            crypto = Path(run([str(cc), '-print-file-name=libcrypto.so']).stdout.strip()).resolve(strict=True)
            crypto_pin = sha(crypto.read_bytes())
            if any(reports[role]['crypto_library_sha256'] != crypto_pin for role in ('core','receipts','transport')):
                raise ValueError('EXACT_CRYPTO_DEPENDENCY_REQUIRED')
            flags = ['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIE','-fvisibility=hidden',
                     '-fstack-protector-strong','-fno-ident','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+temporary+'=/link',
                     '-I'+str(headers),'-pie','-Wl,-z,relro,-z,now,-z,noexecstack']
            run([str(cc), *flags, '-fanalyzer', '-c', str(probe_source), '-o', str(work/'probe.analysis.o')])
            hashes = []
            for index in range(2):
                binary = work/('link-probe-'+str(index))
                run([str(cc), *flags, str(probe_source), '-Wl,--start-group', *archives,
                     '-Wl,--end-group', str(crypto), '-o', str(binary)])
                symbols = run(['/usr/bin/readelf','-W','-s',str(binary)]).stdout
                defined = {row.split()[-1] for row in symbols.splitlines()
                           if len(row.split()) >= 8 and row.split()[3]=='FUNC' and row.split()[6]!='UND'}
                if not set(SYMBOLS) <= defined:raise ValueError('REQUIRED_ABI_SYMBOLS_UNRESOLVED')
                program = run(['/usr/bin/readelf','-W','-l',str(binary)]).stdout
                dynamic = run(['/usr/bin/readelf','-W','-d',str(binary)]).stdout
                needed = sorted(re.findall(r'Shared library: \[([^]]+)\]', dynamic))
                stacks = [line for line in program.splitlines() if 'GNU_STACK' in line]
                if (needed != ['libc.so.6','libcrypto.so.3'] or 'GNU_RELRO' not in program
                        or 'BIND_NOW' not in dynamic or 'PIE' not in dynamic or 'RPATH' in dynamic or 'RUNPATH' in dynamic
                        or len(stacks)!=1 or stacks[0].split()[-2]!='RW'):
                    raise ValueError('LINK_PROBE_HARDENING_UNVERIFIED')
                run(['/usr/bin/strip','--strip-all',str(binary)])
                hashes.append(sha(binary.read_bytes()))
                if index == 0:
                    shutil.copyfile(binary, output/'link-probe.elf.review-only')
                    (output/'link-probe.elf.review-only').chmod(0o400)
                    (output/'readelf-program.txt').write_text(program)
                    (output/'readelf-dynamic.txt').write_text(dynamic)
            if len(set(hashes)) != 1 or sha(crypto.read_bytes()) != crypto_pin:
                raise ValueError('LINK_REPRODUCTION_OR_DEPENDENCY_CHANGED')
        after = evidence.verify(ROOT)
        if after['input_sha256'] != inputs or sha(Path(__file__).read_bytes()) != script_pin or work.exists():
            raise ValueError('INPUTS_CHANGED_OR_CLEANUP_UNCONFIRMED')
        report = {'scope':'unexecuted-native-static-archive-link-diagnostic-not-worker-release',
                  'producer_sha256':script_pin,'pinned_staged_inputs':copied,
                  'c_archives_linked':len(archives),'public_abi_headers_verified':len(seen),
                  'archive_members_verified':member_inputs,'link_probe_static_analysis_passed':True,
                  'required_abi_symbols_resolved':list(SYMBOLS),'probe_sha256':hashes[0],
                  'two_builds_identical':True,'crypto_library_sha256':crypto_pin,
                  'compiler_sha256':sha(cc.read_bytes()),'needed_libraries':needed,
                  'probe_executed':False,'probe_file_executable_permission_requested':False,
                  'fixture_and_accepting_authority_code_linked':False,
                  'private_staging_removed':True,'go_archive_linked_into_c':False,
                  'production_host_entrypoint_implemented':False,'production_factory_installed':False,
                  'full_runtime_dependency_closure_accepted':False,'new_workload_measurements_required':True,
                  'hardware_attestation_verified':False,'production_ready':False,'live_signing_enabled':False}
        (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({'c_archives_linked':len(archives),'abi_symbols_resolved':len(SYMBOLS),
                          'reproducible':True,'probe_executed':False,'production_ready':False}))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        (output/'FAILED_UNAPPROVED.txt').write_text('Link diagnostic unverified; no signer, deployment or production authority is approved.\n')
        raise SystemExit('NATIVE_LINK_DIAGNOSTIC_UNVERIFIED') from None


if __name__ == '__main__':main()
