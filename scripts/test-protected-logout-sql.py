#!/usr/bin/env python3
"""Explicit NEW private PostgreSQL fixture only; no production/cloud connection."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--postgres-root',type=Path,required=True,help='Existing extracted PostgreSQL tools root; no download.')
    parser.add_argument('--python',type=Path,required=True,help='Existing Python with pinned project dependencies.')
    parser.add_argument('--suite',choices=['logout','renewal','reconciliation','all'],default='logout')
    args=parser.parse_args()
    pg=args.postgres_root.resolve();binary=pg/'usr/lib/postgresql/18/bin'
    for name in ('initdb','pg_ctl','psql'):
        if not (binary/name).is_file():raise SystemExit('Existing PostgreSQL 18 toolset required.')
    if not args.python.is_file():raise SystemExit('Existing project Python required.')
    work=Path(tempfile.mkdtemp(prefix='imortal-logout-sql-',dir='/tmp'))
    socket=work/'socket';socket.mkdir(mode=0o700)
    cluster=work/'cluster'
    env={k:v for k,v in os.environ.items() if not k.startswith('PG') and k not in ('IMORTAL_DISPOSABLE_DATABASE','PYTHONPATH','LD_LIBRARY_PATH')}
    env.update(LD_LIBRARY_PATH=str(pg/'usr/lib/x86_64-linux-gnu'),PGHOST=str(socket),PGPORT='55439',
        PGUSER='imortal_fixture_admin',PGDATABASE='imortal_logout_test',IMORTAL_DISPOSABLE_DATABASE='yes',
        PYTHONPATH=str(ROOT/'components/tee-wallet-custody/tests'))
    def run(command,**kwargs):
        return subprocess.run(list(map(str,command)),env=env,check=True,timeout=kwargs.pop('timeout',60),**kwargs)
    attempted=False;passed=False;stopped=False
    try:
        run([binary/'initdb','-D',cluster,'-L',pg/'usr/share/postgresql/18','--auth-local=trust',
            '--auth-host=reject','--no-locale','--encoding=UTF8','-U','imortal_fixture_admin'],stdout=subprocess.DEVNULL)
        attempted=True
        # Private Unix socket only: no TCP listener or shared database.
        options=f"-k {socket} -c listen_addresses='' -c unix_socket_permissions=0700 -p 55439"
        run([binary/'pg_ctl','-D',cluster,'-l',work/'postgres.log','-o',options,'-w','start'],stdout=subprocess.DEVNULL)
        for sql in ('CREATE ROLE imortal_auth_owner NOLOGIN','CREATE ROLE imortal_auth_runtime NOLOGIN',
                    'CREATE DATABASE imortal_logout_test'):
            run([binary/'psql','-d','postgres','-v','ON_ERROR_STOP=1','-c',sql],stdout=subprocess.DEVNULL)
        tests=[]
        if args.suite in ('logout','all'):tests += [
            'test_sql_initial_session.SqlInitialTests.test_protected_logout_revokes_real_sql_session',
            'test_sql_initial_session.SqlInitialTests.test_protected_logout_preserves_new_sql_rotation']
        if args.suite in ('renewal','all'):tests += [
            'test_sql_initial_session.SqlInitialTests.test_protected_renewal_ack_before_real_sql_cas',
            'test_sql_initial_session.SqlInitialTests.test_protected_renewal_preserves_new_sql_rotation']
        if args.suite in ('reconciliation','all'):tests += [
            'test_sql_initial_session.SqlInitialTests.test_sql_reconciliation_restores_publication_without_rewriting_session',
            'test_sql_initial_session.SqlInitialTests.test_sql_reconciliation_rejects_revocation_during_mfa']
        run([args.python,'-m','unittest',*tests,'-v'],
            cwd=ROOT/'components/tee-wallet-custody',timeout=180)
        passed=True
    finally:
        if attempted:
            result=subprocess.run([str(binary/'pg_ctl'),'-D',str(cluster),'-m','fast','-w','stop'],
                env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
            if result.returncode==0:stopped=True
            else:
                status=subprocess.run([str(binary/'pg_ctl'),'-D',str(cluster),'status'],env=env,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
                stopped=status.returncode==3
        else:stopped=True
        if stopped:shutil.rmtree(work)
        print(json.dumps(dict(scope='synthetic-private-postgres-session-regression-only',suite=args.suite,
            tests_passed=passed,fixture_stopped=stopped,fixture_removed=stopped,
            cloud_resources_modified=False,hardware_attestation_verified=False,production_ready=False,registration_activated=False)))
    if not stopped:raise SystemExit('Fixture stop uncertain; private directory retained for inspection: '+str(work))

if __name__=='__main__':main()
