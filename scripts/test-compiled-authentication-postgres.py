"""Run the compiled authentication suite with a private disposable PostgreSQL.

No cloud DB, credentials, production signer or enrollment is used. The local
fixture and public dependency directory are explicitly supplied and bounded.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','postgres-root','dependencies','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    if os.name!='posix' or os.geteuid()==0:raise SystemExit('NONROOT_LOCAL_POSIX_FIXTURE_REQUIRED')
    for path in (a.candidate,a.postgres_root,a.dependencies,a.output):
        if not path.is_absolute() or path.resolve()!=path:raise SystemExit('CANONICAL_FIXTURE_PATH_REQUIRED')
    if a.output.exists() or not a.output.is_relative_to(ROOT/'artifacts') or a.output==ROOT/'artifacts' or a.output.is_relative_to(a.candidate):raise SystemExit('FRESH_SEPARATE_ARTIFACT_REQUIRED')
    binary=a.postgres_root/'usr/lib/postgresql/18/bin'
    if any(not (binary/n).is_file() for n in ('initdb','pg_ctl','psql')):raise SystemExit('EXISTING_POSTGRES18_TOOLS_REQUIRED')
    def dependencies():
        files={}
        for path in a.dependencies.rglob('*'):
            if path.is_symlink():raise ValueError('DEPENDENCY_LINK_DENIED')
            if path.is_file():files[path.relative_to(a.dependencies).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
        if not files:raise ValueError('EXPLICIT_ADAPTER_DEPENDENCIES_REQUIRED')
        return files
    pins=dependencies();a.output.mkdir(mode=0o700)
    work=Path(tempfile.mkdtemp(prefix='imortal-compiled-auth-pg-',dir='/tmp'))
    socket=work/'socket';socket.mkdir(mode=0o700);cluster=work/'cluster'
    env=dict(PATH='/usr/bin:/bin',LANG='C',LD_LIBRARY_PATH=str(a.postgres_root/'usr/lib/x86_64-linux-gnu'),
             PGHOST=str(socket),PGPORT='55442',PGUSER='imortal_fixture_admin',PGDATABASE='imortal_compiled_acceptance',
             PGPASSFILE='/dev/null',PGCONNECT_TIMEOUT='5')
    started=False;stopped=False;completed=False;passed=False
    def run(args,**kw):return subprocess.run([str(v) for v in args],env=env,timeout=kw.pop('timeout',60),**kw)
    def sql(text,database='postgres'):
        result=run([binary/'psql','-X','-w','-qAt','-v','ON_ERROR_STOP=1','-d',database],input=text,text=True,capture_output=True)
        if result.returncode:raise RuntimeError('PRIVATE_FIXTURE_SQL_FAILED')
    try:
        result=run([binary/'initdb','-D',cluster,'-U','imortal_fixture_admin','--no-locale','--encoding=UTF8','--auth-local=trust','--auth-host=reject'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if result.returncode:raise RuntimeError('PRIVATE_FIXTURE_INIT_FAILED')
        result=run([binary/'pg_ctl','-D',cluster,'-l',work/'postgres.log','-o',f"-k {socket} -p 55442 -h '' -c unix_socket_permissions=0700",'-w','start'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if result.returncode:raise RuntimeError('PRIVATE_FIXTURE_START_FAILED')
        started=True
        sql('CREATE ROLE imortal_auth_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;'
            'CREATE ROLE imortal_auth_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;')
        sql('CREATE DATABASE imortal_compiled_acceptance;')
        fixture_env={k:v for k,v in env.items() if not k.startswith('PG') or k in ('PGHOST','PGPORT','PGUSER','PGDATABASE')}
        child_env={**fixture_env,'IMORTAL_DISPOSABLE_DATABASE':'yes','PYTHONPATH':str(a.dependencies),
                   'PYTHONPYCACHEPREFIX':str(work/'bytecode'),'PYTHONNOUSERSITE':'1'}
        # Fail early on wrong ABI/dependencies rather than skipping SQL later.
        probe=subprocess.run([sys.executable,'-c',"import psycopg;assert psycopg.__version__=='3.2.10'"],env=child_env,capture_output=True,timeout=15)
        if probe.returncode:raise RuntimeError('EXACT_LOCAL_PG_ADAPTER_REQUIRED')
        preflight=("import sys,unittest;sys.path[:0]=sys.argv[1:3];"
            "s=unittest.defaultTestLoader.loadTestsFromNames(['test_auth_persistence.Tests.test_real_sql_roundtrip_and_valid_ciphertext_substitution_denied',"
            "'test_auth_persistence.Tests.test_real_sql_commit_then_transport_loss_remains_unavailable']);"
            "r=unittest.TextTestRunner().run(s);sys.exit(0 if r.wasSuccessful() and r.testsRun==2 and not r.skipped else 1)")
        with (a.output/'postgres-preflight.log').open('w') as log:
            probe=subprocess.run([sys.executable,'-c',preflight,str(a.candidate),str(ROOT/'components/tee-wallet-custody/tests')],
                env=child_env,stdout=log,stderr=subprocess.STDOUT,timeout=180)
        if probe.returncode:raise RuntimeError('COMPILED_POSTGRES_PREFLIGHT_FAILED')
        with (a.output/'tests.log').open('w') as log:
            result=subprocess.run([sys.executable,str(ROOT/'scripts/test-compiled-authentication.py'),
                '--candidate',str(a.candidate),'--report',str(a.output/'full-authentication-tests.json'),'--suite','all'],
                cwd=ROOT,env=child_env,stdout=log,stderr=subprocess.STDOUT,timeout=3600)
        completed=True
        report=json.loads((a.output/'full-authentication-tests.json').read_text())
        passed=(result.returncode==0 and report.get('passed') is True and report.get('skipped')==0
                and report.get('source_fallback') is False and dependencies()==pins)
        if not passed:raise RuntimeError('COMPILED_AUTHENTICATION_ACCEPTANCE_FAILED')
    finally:
        if started:
            stopped=run([binary/'pg_ctl','-D',cluster,'-m','fast','-w','stop'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
            if not stopped:stopped=run([binary/'pg_ctl','-D',cluster,'status'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==3
        else:stopped=True
        if stopped:shutil.rmtree(work)
        row={'scope':'disposable-local-postgres-compiled-authentication-only','completed':completed,'passed':passed and stopped,
             'fixture_stopped':stopped,'fixture_removed':stopped,'public_adapter_dependency_hashes':pins,
             'cloud_resources_modified':False,'hardware_attestation_verified':False,'production_ready':False,'live_signing_enabled':False}
        (a.output/'fixture-report.json').write_text(json.dumps(row,indent=2)+'\n')
        if not stopped:print('LOCAL_FIXTURE_STOP_UNCERTAIN; retained '+str(work))
    if not passed or not stopped:raise SystemExit(1)
    print('COMPILED_AUTHENTICATION_AND_LOCAL_POSTGRES_ACCEPTANCE_COMPLETED')


if __name__=='__main__':main()
