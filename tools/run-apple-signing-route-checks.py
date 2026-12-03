"""Xcode Cloud checks only; no device keys, signing, provisioning or network."""
import argparse,hashlib,json,os,platform,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--fixture-sha256',required=True);p.add_argument('--preflight',action='store_true');args=p.parse_args()
    if not args.preflight:
        raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    base=ROOT/'components/apple';policy=base/'Sources/IMortalBiometricLogin/NativeSigningRoutePolicy.swift';bridge=base/'Sources/IMortalBiometricLogin/NativeTradingWebView.swift';vectors=base/'Tests/IMortalBiometricLoginTests/Fixtures/signing-route-vectors.json';runner=ROOT/'tools/native-signing-route-checks.swift'
    if hashlib.sha256(vectors.read_bytes()).hexdigest()!=args.fixture_sha256:raise SystemExit('PINNED_PUBLIC_VECTOR_REQUIRED')
    matrix=json.loads(vectors.read_text())
    if len(matrix['cases'])!=73 or matrix['scope']!='shape-and-routing-not-authority':raise SystemExit('PUBLIC_VECTOR_MATRIX_REQUIRED')
    paths=[policy,bridge,vectors,runner,Path(__file__).resolve()]
    def snapshot():return {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    pins=snapshot()
    if args.preflight:
        print(json.dumps(dict(scope='apple-cloud-check-input-preflight-only',source_sha256=pins,swift_compiled=False,production_ready=False)));return
    if platform.system()!='Darwin':raise SystemExit('APPLE_XCODE_CLOUD_SDK_REQUIRED')
    env={k:os.environ[k] for k in ('PATH','HOME','DEVELOPER_DIR','SDKROOT','TMPDIR') if k in os.environ};env['LC_ALL']='C'
    def run(command):
        r=subprocess.run(command,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=120)
        if r.returncode:
            raise SystemExit('APPLE_SIGNING_ROUTE_CHECK_FAILED')
        return r.stdout.strip()
    mac=run(['xcrun','--sdk','macosx','--show-sdk-path']);ios=run(['xcrun','--sdk','iphonesimulator','--show-sdk-path']);arch=platform.machine()
    if arch not in ('arm64','x86_64'):raise SystemExit('SUPPORTED_CLOUD_ARCH_REQUIRED')
    for sdk,target in [(mac,arch+'-apple-macosx12.0'),(ios,'arm64-apple-ios15.0-simulator')]:
        run(['xcrun','swiftc','-swift-version','5','-parse-as-library','-typecheck','-sdk',sdk,'-target',target,str(policy),str(bridge)])
    with tempfile.TemporaryDirectory(prefix='imortal-cloud-signing-policy-') as temporary:
        binary=Path(temporary)/'public-policy-checks'
        run(['xcrun','swiftc','-swift-version','5','-O','-parse-as-library','-sdk',mac,'-target',arch+'-apple-macosx12.0',str(policy),str(runner),'-o',str(binary)])
        if run([str(binary),str(vectors)])!='APPLE_NATIVE_SIGNING_ROUTE_VECTORS_73_PASSED':raise SystemExit('APPLE_VECTOR_EXECUTION_REQUIRED')
    if pins!=snapshot():raise SystemExit('APPLE_INPUT_DRIFT')
    print(json.dumps(dict(scope='apple-cloud-signing-route-software-only',source_sha256=pins,macos_typecheck_passed=True,ios_simulator_typecheck_passed=True,macos_vectors_passed=73,hardware_or_biometrics_accepted=False,production_ready=False,live_signing_enabled=False)))
if __name__=='__main__':main()
