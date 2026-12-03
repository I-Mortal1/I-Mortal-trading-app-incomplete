#!/usr/bin/env python3
"""Local acceptance runner. Never provisions, logs in, signs real funds or activates.

Requires preinstalled SDK/dependencies. Run from a developer terminal that permits
child processes and loopback sockets. Writes test output, not private settings.
A successful run is software-fixture evidence, never production readiness.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);parser.add_argument('--only',nargs='+',help='Run selected named checks without hiding failures.');args=parser.parse_args()
    output=args.output.resolve()
    if not output.is_relative_to(ROOT/'artifacts') or output==ROOT/'artifacts':raise SystemExit('Choose a dedicated directory within workspace artifacts.')
    output.mkdir(parents=True,exist_ok=True)
    steps=[
        ('inference-tee-preflight', [sys.executable,'deployment/inference-tee/preflight.py'],2,30),
        ('custody', [sys.executable,'-m','unittest','discover','-s','components/tee-wallet-custody/tests','-v'],0,180),
        ('google-hsm-enrollment', [sys.executable,'-m','unittest','discover','-s','deployment/google-hsm','-p','test_*.py','-v'],0,60),
        ('azure-template', [sys.executable,'-m','unittest','discover','-s','tests/azure-sev-snp','-v'],0,60),
        ('google-project-preflight', [sys.executable,'-m','unittest','discover','-s','deployment/google-sev-snp','-p','test_*.py','-v'],0,60),
        ('google-launch-diagnostic', ['go','-C','deployment/google-sev-snp/launch-diagnostic','test','-mod=readonly','-buildvcs=false','-count=1','./...'],0,180),
        ('root-build', ['dotnet','build','src/I-Mortal.TrustBroker.csproj','--no-restore','-p:SelfContained=false','-p:PublishSingleFile=false','-p:PublishTrimmed=false','-p:RuntimeIdentifier=','--verbosity','minimal'],0,180),
        ('root-commit-hook', ['dotnet','run','--project','components/tee-wallet-custody/root-bridge-tests/RootBridgeTests.csproj','--no-restore','--verbosity','quiet'],0,180),
        ('wallet-provisioning', ['node','components/wallet-provisioning/tests/run.mjs'],0,300),
        ('local-agent', ['node','components/local-trading-agent/tests/run.mjs'],0,1800),
        ('release-hardening', ['npm','test','--prefix','tools/release-hardening'],0,60),
        ('wallet-ui', ['node','components/wallet-ui-tests/run.mjs'],0,2400),
        ('readiness', [sys.executable,'scripts/audit-tee-readiness.py','--output',str(output/'source-review.json')],2,60),
        ('custody-preflight', [sys.executable,'components/tee-wallet-custody/preflight.py','deployment/azure-sev-snp/custody.example.json'],2,60)
    ]
    # These suites were previously omitted from the umbrella runner. Keep local
    # account/device/provider/UI checks distinct from real deployment acceptance.
    for directory,project in [
        ('account-authentication-tests','IMortal.AccountAuthentication.Tests'),
        ('desktop-device-keys-tests','IMortal.DeviceKeys.Tests'),
        ('native-device-session-tests','IMortal.NativeDeviceSession.Tests'),
        ('exchange-connection-tests','IMortal.ExchangeConnections.Tests'),
        ('oneclaw-connection-tests','IMortal.OneClawConnections.Tests'),
        ('inference-holdings-tests','IMortal.InferenceHoldings.Tests'),
        ('market-feed-tests','IMortal.MarketFeed.Tests'),
        ('transaction-history-tests','IMortal.Transactions.Tests')]:
        steps.append((directory,['dotnet','run','--project',f'components/{directory}/{project}.csproj','--no-restore','-p:BuildInParallel=false','-m:1'],0,180))
    steps.extend([
        ('scaling-policy',[sys.executable,'-m','unittest','discover','-s','deployment/scale','-p','test_*.py','-v'],0,60),
        ('wallet-contracts',['npm','test','--prefix','components/wallet-contracts'],0,300),
        ('host-build',['dotnet','build','components/account-authentication-host/IMortal.AccountAuthentication.Host.csproj','--no-restore','-m:1','-nr:false','--verbosity','minimal'],0,180),
        ('windows-host-build',['dotnet','build','components/windows-device-host/IMortal.WindowsDeviceHost.csproj','--no-restore','-m:1','-nr:false','--verbosity','minimal'],0,180),
        ('oneclaw-offline',[sys.executable,'-m','unittest','discover','-s','components/oneclaw-connection-tests','-p','test_*.py','-v'],0,120),
        ('linux-host',[sys.executable,'-m','unittest','discover','-s','components/linux-device-host','-p','test_*.py','-v'],0,120),
        ('validator-model',[sys.executable,'-m','unittest','discover','-s','read-only-probes/validator-composition-model','-p','test_*.py','-v'],0,120),
        ('bankr-setup-offline',[sys.executable,'components/local-trading-agent/tests/test_bankr_setup.py'],0,120),
        ('authentication-api',[sys.executable,'components/account-authentication-tests/test_api.py'],0,150),
        ('exchange-api',[sys.executable,'components/exchange-connection-tests/test_api.py'],0,150),
        ('qr-protocol',['node','components/account-authentication-tests/test_qr.mjs'],0,120),
        ('exchange-code',['node','components/account-authentication-tests/test_exchange_code.mjs'],0,120),
        ('export-security',[sys.executable,'-m','unittest','discover','-s','publication/I-Mortal-trading-app/tools','-p','test_export_security.py','-v'],0,60),
        ('root-foundation',[sys.executable,'read-only-probes/foundation-20260930/verify.py'],0,180)
    ])
    if args.only:
        unknown=set(args.only)-{step[0] for step in steps}
        if unknown:parser.error('Unknown checks: '+', '.join(sorted(unknown)))
        steps=[step for step in steps if step[0] in args.only]
    env=dict(os.environ);env['PYTHONDONTWRITEBYTECODE']='1';env['PYTHONPATH']=str(ROOT/'components/tee-wallet-custody')
    results=[]
    for name,command,expected,timeout in steps:
        print(f'Running {name}',flush=True)
        try:
            with (output/f'{name}.txt').open('wb') as log:
                step_env=dict(env)
                if name=='google-launch-diagnostic':
                    # Build dependencies explicitly first; acceptance never
                    # downloads a compiler, follows a workspace replacement or
                    # silently refreshes the selected dependency graph.
                    step_env.update(GOTOOLCHAIN='local',GOWORK='off',GOENV='off',GOPROXY='off',
                                    CGO_ENABLED='0',GOFLAGS='-p=2 -trimpath -mod=readonly -buildvcs=false')
                result=subprocess.run(command,cwd=ROOT,env=step_env,stdout=log,stderr=subprocess.STDOUT,timeout=timeout,check=False)
            item={'step':name,'exitCode':result.returncode,'expectedExitCode':expected,'passed':result.returncode==expected}
        except (OSError,subprocess.TimeoutExpired) as error:
            item={'step':name,'passed':False,'errorType':type(error).__name__}
        results.append(item)
        print(f"{name}: {'PASS' if item['passed'] else 'FAIL'}",flush=True)
    report={'recordedAtUtc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'productionReady':False,'wholeProjectTeeEnforced':False,'hardwareAcceptancePerformed':False,'resourcesProvisioned':False,'fixturesOnly':True,'selectedChecks':args.only,'results':results}
    # Hash only this runner's completed step logs. Independent checks may still
    # be writing other files in the same evidence directory.
    report['logs']={p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                    for item in results if (p:=output/(item['step']+'.txt')).is_file()}
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
    return 0 if all(r['passed'] for r in results) else 1

if __name__=='__main__':raise SystemExit(main())
