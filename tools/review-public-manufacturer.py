"""Refresh public manufacturer evidence without changing any trust approval."""
import argparse
import ast
from datetime import datetime,timezone
import hashlib
import io
import json
from pathlib import Path
import re
import signal
import ssl
import urllib.request
import zipfile
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

root=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args();output=args.output.absolute()
if output.resolve()!=output or not output.is_relative_to(root/'artifacts') or output.exists():raise SystemExit('FRESH_CANONICAL_OUTPUT_REQUIRED')
output.mkdir(mode=0o700)
URL='https://cn.marvell.com/content/dam/marvell/en/public-collateral/security-solutions/liquidsecurity-certificate-cnxxxxx-nfbe-x.0-g-v3.zip'
SAMPLE='https://raw.githubusercontent.com/GoogleCloudPlatform/python-docs-samples/main/kms/attestations/verify_attestation_chains.py'
expected=json.loads((root/'deployment/google-hsm/trust/marvell-v3-renewal-provenance.json').read_text())['certificate_der_sha256']
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*_):raise RuntimeError('PUBLIC_SOURCE_REDIRECT_DENIED')
def fetch(url,limit):
    context=ssl.create_default_context();context.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=context))
    def timeout(*_):raise TimeoutError()
    previous=signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,30)
    try:
        with opener.open(urllib.request.Request(url,headers={'User-Agent':'I-Mortal-public-evidence-review/1.0'}),timeout=10) as response:
            if response.status!=200 or response.geturl()!=url:raise ValueError()
            data=response.read(limit+1)
        if len(data)>limit:raise ValueError()
        return data
    finally:signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous)
report=dict(scope='current-public-evidence-review-not-enrollment',manufacturer_source=URL,
    manufacturer_trust_approved=False,current_revocation_policy_enrolled=False,policy_changed=False,
    private_keys_read=False,production_ready=False,live_signing_enabled=False)
try:
    raw=fetch(URL,262144);(output/'manufacturer-bundle.zip').write_bytes(raw)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries=[entry for entry in archive.infolist() if entry.filename=='cavium_cert.crt']
        if len(entries)!=1 or entries[0].file_size>65536:raise ValueError()
        with archive.open(entries[0]) as stream:pem=stream.read(65537)
    if len(pem)>65536:raise ValueError()
    cert=x509.load_pem_x509_certificate(pem);der=cert.public_bytes(serialization.Encoding.DER)
    if cert.issuer!=cert.subject:raise ValueError()
    cert.public_key().verify(cert.signature,cert.tbs_certificate_bytes,padding.PKCS1v15(),cert.signature_hash_algorithm)
    (output/'manufacturer-candidate.pem').write_bytes(pem)
    observed=hashlib.sha256(der).hexdigest();now=datetime.now(timezone.utc)
    report.update(certificate_parsed=True,self_signature_verified=True,certificate_der_sha256=observed,
        matches_previously_reviewed_candidate=observed==expected,
        within_certificate_dates=cert.not_valid_before_utc<=now<cert.not_valid_after_utc,
        not_before=cert.not_valid_before_utc.isoformat(),not_after=cert.not_valid_after_utc.isoformat(),
        certificate_serial_non_positive=cert.serial_number<=0,bundle_sha256=hashlib.sha256(raw).hexdigest())
except Exception as error:report['manufacturer_failure']=type(error).__name__
try:
    source=fetch(SAMPLE,131072);(output/'google-sample-public.txt').write_bytes(source)
    # Inspect syntax only. Never import/execute the upstream verifier. Python's
    # parser combines adjacent literal strings, including parenthesized URLs.
    values=[node.value.value for node in ast.walk(ast.parse(source)) if isinstance(node,ast.Assign)
        and any(isinstance(target,ast.Name) and target.id=='MANUFACTURER_CERT_URL' for target in node.targets)
        and isinstance(node.value,ast.Constant) and type(node.value.value) is str]
    if len(values)!=1:raise ValueError()
    url=values[0]
    if not url.startswith('https://www.marvell.com/'):raise ValueError()
    report.update(google_sample_source=SAMPLE,google_sample_sha256=hashlib.sha256(source).hexdigest(),
        google_sample_manufacturer_url=url,google_sample_names_v3_bundle='cnxxxxx-nfbe-x.0-g-v3.zip' in url)
except Exception as error:report['google_sample_failure']=type(error).__name__
(output/'review.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k not in ('manufacturer_source','google_sample_source','google_sample_manufacturer_url')}))
