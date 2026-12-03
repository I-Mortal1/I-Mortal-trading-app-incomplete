#!/usr/bin/env python3
"""Package only public compiled mail review inputs; never deploys or approves."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]
TESTS=('test_mailbox_worker', 'test_mailbox_factory', 'test_mailbox_plans', 'test_mailbox_listener', 'test_mailbox_receiver', 'test_mailbox_tls', 'test_release_status', 'test_google_snp_channel', 'test_client_release', 'test_google_hsm', 'test_evm_runtime_authority', 'test_snp_runtime', 'test_trading_gateway', 'test_trading_operations', 'test_inference_operations', 'test_titan_inputs', 'test_titan_admission', 'test_titan_authority','test_titan_composition','test_titan_enrollment','test_titan_credentials',
       'test_titan_email','test_titan_quota','test_email_verification','test_registration_email_bridge',
       'test_google_snp', 'test_operation_boundary','test_registration_tee','test_measured_workload')


def package(candidate,inventory_sha,wheelhouse,output):
    output=Path(output)
    if not output.is_absolute() or output.parent.resolve()!=output.parent or output.exists() or output.is_symlink():raise ValueError('fresh output required')
    # I_Mortal: importing this review helper must not initialize builder dependencies.
    SPEC=importlib.util.spec_from_file_location('mail_image',ROOT/'deployment/registration-core/immutable-worker/build-mail-candidate.py')
    image=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(image)

    snapshot=image.snapshot(candidate,inventory_sha)
    files={name.replace('application/','candidate/',1):value[0] for name,value in snapshot.items()}
    lock=image.worker.regular(ROOT/'components/tee-wallet-custody/requirements-linux-py312.lock')
    files['requirements.lock']=lock
    for name,raw in image.libraries.wheels(wheelhouse,image.libraries.requirements(lock)).items():files['wheels/'+name]=raw
    for name in TESTS:files['tests/'+name+'.py']=image.worker.regular(ROOT/'components/tee-wallet-custody/tests'/(name+'.py'))
    files['review-mail-candidate.py']=image.worker.regular(ROOT/'scripts/review-mail-candidate.py')
    files['prepare-python-runtime.py']=image.worker.regular(ROOT/'deployment/registration-core/immutable-worker/prepare-python-runtime.py')
    output.mkdir(mode=0o700)
    archive=output/'imortal-mail-cp312-review.zip'
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
        for name,raw in sorted(files.items()):z.writestr(name,raw)
    if image.snapshot(candidate,inventory_sha)!=snapshot:raise ValueError('candidate changed')
    (output/'file-hashes.json').write_text(json.dumps({n:hashlib.sha256(v).hexdigest() for n,v in sorted(files.items())},indent=2)+'\n')
    result=dict(scope='public-software-review-package-not-approved-release',sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
        inventory_sha256=inventory_sha,files=len(files),first_party_runtime_source_included=False,
        test_fixture_source_included=True,credentials_included=False,production_ready=False)
    (output/'archive.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','inventory-sha','wheelhouse','output'):parser.add_argument('--'+name,required=True)
    try:print(json.dumps(package(**vars(parser.parse_args())),indent=2))
    except Exception:raise SystemExit('PUBLIC_MAIL_REVIEW_PACKAGE_FAILED; no deployment or approval attempted')
