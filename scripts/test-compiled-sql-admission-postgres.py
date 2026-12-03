#!/usr/bin/env python3
"""Run compiled SQL admission checks on private disposable PostgreSQL."""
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
    p.add_argument('--candidate',type=Path,required=True)
    p.add_argument('--report',type=Path,required=True)
    p.add_argument('--service',type=Path,required=True,help='Reviewed compiled SQL admission directory')
    a=p.parse_args();candidate=a.candidate;report=a.report;service=a.service
    for path in (candidate,report,service):
        if not path.is_absolute() or path.resolve()!=path or not path.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_REQUIRED')
    receipt=report.with_name(report.stem+'.fixture.json')
    if report.exists() or receipt.exists() or report.is_relative_to(candidate) or report.is_relative_to(service):raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    wrapper_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    pg=Path('/tmp/imortal-postgres-tools/root');binary=pg/'usr/lib/postgresql/18/bin'
    adapter=Path('/tmp/imortal-auth-adapter-venv/lib/python3.13/site-packages')
    for name in ('initdb','pg_ctl','psql'):
        if not (binary/name).is_file():raise ValueError('PREPARED_POSTGRES_TOOLS_REQUIRED')
    work=Path(tempfile.mkdtemp(prefix='imortal-compiled-persistence-',dir='/tmp'));socket=work/'socket';socket.mkdir(mode=0o700)
    cluster=work/'cluster';started=False;stopped=False
    env=dict(PATH='/usr/bin:/bin',LANG='C',LD_LIBRARY_PATH=str(pg/'usr/lib/x86_64-linux-gnu'))
    def run(args,**kw):return subprocess.run([str(x) for x in args],env=env,timeout=kw.pop('timeout',60),**kw)
    try:
        with (work/'setup.log').open('w') as log:
            run([binary/'initdb','-D',cluster,'-L',pg/'usr/share/postgresql/18','--auth-local=trust','--auth-host=reject','--no-locale','--encoding=UTF8','-U','imortal_fixture_admin'],stdout=log,stderr=log,check=True)
            started=True
            run([binary/'pg_ctl','-D',cluster,'-l',work/'postgres.log','-o',f"-k {socket} -c listen_addresses='' -c unix_socket_permissions=0700 -p 55449",'-w','start'],stdout=log,stderr=log,check=True)
            run([binary/'psql','-X','-w','-qAt','-v','ON_ERROR_STOP=1','-h',socket,'-p','55449','-U','imortal_fixture_admin','-d','postgres'],input='CREATE ROLE imortal_auth_owner NOLOGIN; CREATE ROLE imortal_auth_runtime NOLOGIN; CREATE ROLE fixture_app_login LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; GRANT imortal_auth_runtime TO fixture_app_login; CREATE DATABASE imortal_compiled_fixture;',text=True,stdout=log,stderr=log,check=True)
        program=r'''
import ctypes.util,hashlib,importlib.machinery,json,sys,unittest
from pathlib import Path
root,candidate,adapter,libpq,report=map(Path,sys.argv[1:6])
service=Path(sys.argv[6]);service_raw=(service/'inventory.json').read_bytes();service_inv=json.loads(service_raw)
if service_inv.get('soabi')!='cpython-312-x86_64-linux-gnu' or service_inv.get('artifact')!='admission.cpython-312-x86_64-linux-gnu.so':raise ValueError('REVIEWED_SQL_ADMISSION_ABI_REQUIRED')
if any(service_inv.get(flag) is not True for flag in ('source_free','docstrings_removed','hidden_native_visibility')) or any(service_inv.get(flag) is not False for flag in ('production_ready','release_approved','live_signing_enabled')):raise ValueError('UNAPPROVED_HARDENED_CANDIDATE_REQUIRED')
if {p.name for p in service.iterdir()}!={'inventory.json',service_inv['artifact'],'INCOMPLETE_DO_NOT_DEPLOY.txt'}:raise ValueError('EXACT_SERVICE_CANDIDATE_REQUIRED')
inv_raw=(candidate/'inventory.json').read_bytes();inv=json.loads(inv_raw)
checks={root/name:digest for name,digest in inv['sources'].items()}
checks.update({candidate/name:digest for name,digest in inv['artifacts'].items()})
checks.update({service/service_inv['artifact']:service_inv['artifact_sha256'],root/'components/protected-sql-admission/admission.py':service_inv['source_sha256']})
for name in ('components/tee-wallet-custody/tests/test_auth_persistence.py','components/tee-wallet-custody/tests/test_auth_postgres_integration.py','deployment/registration-core/postgres/001-auth-state.sql','deployment/registration-core/postgres/002-runtime-grants.sql','deployment/registration-core/postgres/local_fixture.py','scripts/test-compiled-sql-admission-postgres.py','components/protected-sql-admission/test_admission_postgres.py','deployment/registration-core/postgres/003-connection-identity-check.sql'):
 path=root/name;checks[path]=hashlib.sha256(path.read_bytes()).hexdigest()
def unchanged():
 for path,digest in checks.items():
  if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1 or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError('FIXTURE_OR_CANDIDATE_CHANGED')
 if (candidate/'inventory.json').read_bytes()!=inv_raw or (service/'inventory.json').read_bytes()!=service_raw:raise ValueError('INVENTORY_CHANGED')
unchanged()
sys.path[:0]=[str(service),str(candidate),str(root/'components/protected-sql-admission'),str(root/'components/tee-wallet-custody/tests')]
sys.path.extend([str(adapter),'/usr/lib/python3/dist-packages'])
# Fixed local libpq discovery only; no production transport or trust is changed.
original=ctypes.util.find_library
ctypes.util.find_library=lambda name:str(libpq) if name=='pq' else original(name)
import psycopg
import admission
if not isinstance(admission.__loader__,importlib.machinery.ExtensionFileLoader) or Path(admission.__file__).resolve()!=service/service_inv['artifact']:raise ValueError('COMPILED_SQL_ADMISSION_REQUIRED')
import test_admission_postgres
suite=unittest.defaultTestLoader.loadTestsFromModule(test_admission_postgres)
names=[str(test) for test in suite]
result=unittest.TextTestRunner(verbosity=2).run(suite)
for name,module in list(sys.modules.items()):
 if name=='imortal_custody' or name.startswith('imortal_custody.'):
  if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(candidate):raise ValueError('SOURCE_FALLBACK_DENIED')
unchanged()
passed=result.wasSuccessful() and result.testsRun==4 and not result.skipped and not result.expectedFailures
row=dict(scope='local-disposable-postgres-compiled-sql-admission-only',service_inventory_sha256=hashlib.sha256(service_raw).hexdigest(),expected_tests=4,tests_run=result.testsRun,passed=passed,skipped=len(result.skipped),failures=len(result.failures),errors=len(result.errors),test_ids=names,inventory_sha256=hashlib.sha256(inv_raw).hexdigest(),source_fallback=False,adapter_version=psycopg.__version__,adapter_implementation=psycopg.pq.__impl__,source_sha256={str(p.relative_to(root)):sha for p,sha in checks.items() if p.is_relative_to(root) and not p.is_relative_to(candidate)},production_ready=False,registration_activated=False,live_signing_enabled=False)
with report.open('x') as f:json.dump(row,f,indent=2)
raise SystemExit(0 if passed else 1)
'''
        child_env=dict(env,PGHOST=str(socket),PGPORT='55449',PGUSER='imortal_fixture_admin',PGDATABASE='imortal_compiled_fixture',IMORTAL_DISPOSABLE_DATABASE='yes',PSYCOPG_IMPL='python')
        result=subprocess.run([sys.executable,'-I','-B','-X','pycache_prefix='+str(work/'cache'),'-c',program,str(ROOT),str(candidate),str(adapter),str(pg/'usr/lib/x86_64-linux-gnu/libpq.so.5'),str(report),str(service)],env=child_env,cwd=ROOT,timeout=180)
        returncode=result.returncode
    finally:
        if started:
            stopped=run([binary/'pg_ctl','-D',cluster,'-m','fast','-w','stop'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
            if not stopped:stopped=run([binary/'pg_ctl','-D',cluster,'status'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==3
        if not started or stopped:shutil.rmtree(work)
        else:raise RuntimeError('LOCAL_FIXTURE_STOP_UNCERTAIN; retained fixture for inspection')
    if hashlib.sha256(Path(__file__).read_bytes()).hexdigest()!=wrapper_sha:raise ValueError('FIXTURE_WRAPPER_CHANGED')
    if returncode==0:
        raw=report.read_bytes();row=json.loads(raw)
        if row.get('passed') is not True or row.get('skipped')!=0:raise ValueError('COMPLETE_TEST_RESULT_REQUIRED')
        value=dict(scope='local-disposable-postgres-fixture-receipt-not-tee-approval',
            compiled_sql_admission=True,report_sha256=hashlib.sha256(raw).hexdigest(),
            wrapper_sha256=wrapper_sha,fixture_stopped=True,fixture_removed=True,
            production_ready=False,registration_activated=False,live_signing_enabled=False)
        with receipt.open('x') as output:json.dump(value,output,indent=2)
    return returncode

if __name__=='__main__':raise SystemExit(main())
