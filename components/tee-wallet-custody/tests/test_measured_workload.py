"""Synthetic SOFTWARE TPM wire proofs, not hardware/production acceptance."""
import base64, copy, hashlib, struct, unittest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ed25519, ec, utils
from imortal_custody.common import CustodyDenied, canonical, digest
from imortal_custody.measured_workload import MeasuredWorkloadProof, SignedWorkloadEnrollment, channel_pcr_policy, _Reader, _ima


def b64(raw): return base64.b64encode(raw).decode()
def sized(raw, fmt='>H'): return struct.pack(fmt, len(raw))+raw

def fixture(root, ak, channel, binding_override=None,channel_profile='tpm-rsassa-sha256-v1'):
    pss=channel_profile=='tpm-rsapss-sha256-v2'
    creation=channel_profile=='tpm-ecdsa-p384-creation-v4'
    ecc=creation or channel_profile=='tpm-ecdsa-p384-sha384-v3'
    version='v4' if creation else 'v3' if ecc else ('v2' if pss else 'v1')
    boot = {str(i): hashlib.sha256(('fixture-PCR'+str(i)).encode()).hexdigest() for i in range(10)}
    boot_aggregate = hashlib.sha256(b''.join(bytes.fromhex(boot[str(i)]) for i in range(10))).hexdigest()
    auth = channel_pcr_policy(boot)
    channel_der = channel.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    binding = {'protocol': 'imortal-trading-attestation-v1', 'nonce': 'a'*64, 'policy_digest': 'b'*64, 'workload_digest': 'c'*64, 'request_digest': 'd'*64, 'channel_spki_digest': hashlib.sha256(channel_der).hexdigest()}
    if binding_override: binding.update(binding_override)
    hardware = {'report_sha256': hashlib.sha256(b'fixture-report').hexdigest(), 'snp_report_id': 'e'*64}
    qname = b'\x00\x0b'+hashlib.sha256(b'qualified fixture AK').digest()
    files = {'boot_aggregate': boot_aggregate, '/opt/imortal/signer': 'f'*64}
    payload = {'protocol': 'imortal-snp-workload-enrollment-v1', 'policy_digest': binding['policy_digest'], 'workload_digest': binding['workload_digest'], 'snp_report_id': hardware['snp_report_id'], 'ak_spki_b64': b64(ak.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)), 'ak_qualified_name': qname.hex(), 'ak_origin': 'snp-protected-bootstrap', 'bootstrap_acceptance_digest': '1'*64, 'boot_pcrs': boot, 'ima_files': files, 'signer_path': '/opt/imortal/signer', 'channel_auth_policy': auth, 'reset_count': 1, 'restart_count': 2, 'issued_at': 900, 'expires_at': 1100}
    payload['protocol']='imortal-snp-workload-enrollment-'+version
    if pss or ecc:payload['channel_signature_profile']=channel_profile
    if creation:payload['channel_creation_hash']=hashlib.sha256(b'synthetic-creation-data').hexdigest()
    enrollment = {'payload': payload, 'signature': base64.urlsafe_b64encode(root.sign(canonical(payload))).decode().rstrip('=')}
    commitment = canonical({'protocol': 'imortal-snp-workload-proof-'+version, 'binding': binding, 'report_sha256': hardware['report_sha256']})
    nonce = hashlib.sha256(commitment).digest()
    def header(kind): return struct.pack('>IH', 0xff544347, kind)+sized(qname)+sized(nonce)+struct.pack('>QIIBQ', 200, 1, 2, 1, 1)
    log, pcr = b'', bytes(32)
    for path, h in files.items():
        template = sized(b'sha256:\0'+bytes.fromhex(h), '<I')+sized(path.encode()+b'\0', '<I')
        log += struct.pack('<I', 10)+hashlib.sha1(template).digest()+sized(b'ima-ng\0', '<I')+sized(template, '<I')
        pcr = hashlib.sha256(pcr+hashlib.sha256(template).digest()).digest()
    pcrs = dict(boot, **{'10': pcr.hex()})
    quote = header(0x8018)+struct.pack('>IHB', 1, 0x000b, 3)+b'\xff\x07\x00'+sized((hashlib.sha384 if ecc else hashlib.sha256)(b''.join(bytes.fromhex(pcrs[str(i)]) for i in range(11))).digest())
    numbers = channel.public_key().public_numbers()
    public = b'' if ecc else struct.pack('>HHI', 1, 0x000b, 0x000400b2)+sized(bytes.fromhex(auth))+struct.pack('>HHHHI', 0x0010, 0x0016 if pss else 0x0014, 0x000b, 3072, 65537)+sized(numbers.n.to_bytes(384, 'big'))
    if ecc:
        public=struct.pack('>HHI',0x0023,0x000b,0x000400b2)+sized(bytes.fromhex(auth))+struct.pack('>HHHHH',0x0010,0x0018,0x000c,0x0004,0x0010)+sized(numbers.x.to_bytes(48,'big'))+sized(numbers.y.to_bytes(48,'big'))
    name = b'\x00\x0b'+hashlib.sha256(public).digest()
    certify = header(0x801a if creation else 0x8017)+sized(name)+sized(bytes.fromhex(payload['channel_creation_hash']) if creation else b'\x00\x0b'+hashlib.sha256(b'qualified fixture channel').digest())
    def sig(raw):
        if ecc:
            r,s=utils.decode_dss_signature(ak.sign(raw,ec.ECDSA(hashes.SHA384())))
            return b64(struct.pack('>HH',0x0018,0x000c)+sized(r.to_bytes(48,'big'))+sized(s.to_bytes(48,'big')))
        return b64(struct.pack('>HH', 0x0014, 0x000b)+sized(ak.sign(raw, padding.PKCS1v15(), hashes.SHA256())))
    channel_padding=padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32) if pss else padding.PKCS1v15()
    proof = {'protocol': 'imortal-snp-measured-workload-'+version, 'enrollment': enrollment, 'quote_b64': b64(quote), 'quote_signature_b64': sig(quote), 'pcrs': pcrs, 'ima_log_b64': b64(log), 'channel_public_b64': b64(public), 'certify_b64': b64(certify), 'certify_signature_b64': sig(certify), 'channel_signature_b64': b64(channel.sign(commitment,ec.ECDSA(hashes.SHA384())) if ecc else channel.sign(commitment,channel_padding, hashes.SHA256()))}
    return binding, hardware, proof


class MeasuredWorkloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ed25519.Ed25519PrivateKey.generate()
        cls.ak = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.channel = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def setUp(self):
        self.current = True
        self.binding, self.hardware, self.proof = fixture(self.root, self.ak, self.channel)
        self.verifier = MeasuredWorkloadProof(enrollment=SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(), current=lambda *_: self.current))

    def verify(self, proof=None, binding=None, hardware=None, now=1000):
        return self.verifier.verify(proof if proof is not None else self.proof, binding=binding or self.binding, hardware=hardware or self.hardware, now=now)

    def resign(self, proof):
        proof['enrollment']['signature'] = base64.urlsafe_b64encode(self.root.sign(canonical(proof['enrollment']['payload']))).decode().rstrip('=')

    def test_full_software_wire_proof_and_certified_channel(self):
        self.assertEqual(self.verify(), {'binding_digest': digest(self.binding), 'workload_digest': self.binding['workload_digest'], 'channel_spki_digest': self.binding['channel_spki_digest']})

    def test_every_request_binding_field_and_report_are_bound(self):
        for k in self.binding:
            b = dict(self.binding); b[k] = '2'*64
            with self.subTest(k=k), self.assertRaises(CustodyDenied): self.verify(binding=b)
        for k in self.hardware:
            h = dict(self.hardware); h[k] = '3'*64
            with self.subTest(k=k), self.assertRaises(CustodyDenied): self.verify(hardware=h)

    def test_signature_proofs_cannot_be_altered_or_appended(self):
        for k in ('quote_b64', 'quote_signature_b64', 'certify_b64', 'certify_signature_b64', 'channel_signature_b64', 'channel_public_b64'):
            for alter in (lambda b: b+b'\0', lambda b: bytes([b[0]^1])+b[1:]):
                p = copy.deepcopy(self.proof); p[k] = b64(alter(base64.b64decode(p[k])))
                with self.subTest(k=k), self.assertRaises(CustodyDenied): self.verify(p)

    def test_missing_measurement_or_unapproved_file_is_rejected(self):
        p = copy.deepcopy(self.proof); p['ima_log_b64'] = b64(b'')
        with self.assertRaises(CustodyDenied): self.verify(p)
        p = copy.deepcopy(self.proof); p['enrollment']['payload']['ima_files']['/opt/imortal/signer'] = '0'*64; self.resign(p)
        with self.assertRaises(CustodyDenied): self.verify(p)
        p = copy.deepcopy(self.proof); p['pcrs']['10'] = '0'*64
        with self.assertRaises(CustodyDenied): self.verify(p)

    def test_expiry_revocation_and_provider_vtpm_are_rejected(self):
        for now in (899, 1100):
            with self.assertRaises(CustodyDenied): self.verify(now=now)
        self.current = False
        with self.assertRaises(CustodyDenied): self.verify()
        self.current = True
        p = copy.deepcopy(self.proof); p['enrollment']['payload']['ak_origin'] = 'google-host-managed-vtpm'; self.resign(p)
        with self.assertRaises(CustodyDenied): self.verify(p)

    def test_reboot_and_changed_boot_policy_require_new_enrollment(self):
        for k in ('reset_count', 'restart_count'):
            p = copy.deepcopy(self.proof); p['enrollment']['payload'][k] += 1; self.resign(p)
            with self.subTest(k=k), self.assertRaises(CustodyDenied): self.verify(p)
        p = copy.deepcopy(self.proof); p['enrollment']['payload']['boot_pcrs']['7'] = '0'*64; self.resign(p)
        with self.assertRaises(CustodyDenied): self.verify(p)

    def test_untrusted_enrollment_key_and_schema_are_rejected(self):
        p = copy.deepcopy(self.proof); p['enrollment']['signature'] = 'a'*86
        with self.assertRaises(CustodyDenied): self.verify(p)
        p = copy.deepcopy(self.proof); p['enrollment']['payload']['approved'] = True; self.resign(p)
        with self.assertRaises(CustodyDenied): self.verify(p)

    def test_readers_and_ima_parser_reject_truncation_and_lengths(self):
        log = base64.b64decode(self.proof['ima_log_b64'])
        for raw in (b'', log[:-1], b'\xff'*40, log+b'\0'):
            with self.assertRaises(ValueError): _ima(raw, self.proof['enrollment']['payload']['ima_files'], '/opt/imortal/signer')
        for raw in (b'', b'\xff', b'\xff'*4):
            with self.assertRaises((ValueError, struct.error)): _Reader(raw).sized()

    def test_google_vtpm_requires_explicit_trust_and_signed_origin(self):
        p = copy.deepcopy(self.proof)
        p['enrollment']['payload']['ak_origin'] = 'google-host-managed-vtpm'
        self.resign(p)
        with self.assertRaises(CustodyDenied): self.verify(p)
        verifier = MeasuredWorkloadProof(enrollment=SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(), current=lambda *_: True, trust_model='google-vtpm-plus-snp'))
        result = verifier.verify(p, binding=self.binding, hardware=self.hardware, now=1000)
        self.assertEqual(result['binding_digest'], digest(self.binding))
        with self.assertRaises(CustodyDenied): verifier.verify(self.proof, binding=self.binding, hardware=self.hardware, now=1000)

    def test_channel_key_cannot_add_auth_bypass_or_weaken_pcr_policy(self):
        from imortal_custody.measured_workload import _channel_public
        raw = base64.b64decode(self.proof['channel_public_b64'])
        auth = self.proof['enrollment']['payload']['channel_auth_policy']
        _channel_public(raw, self.binding['channel_spki_digest'], auth)
        for attributes in (0x000400f2, 0x000400a0, 0x000600b2, 0x00040032):
            bad = raw[:4]+struct.pack('>I', attributes)+raw[8:]
            with self.subTest(attributes=attributes), self.assertRaises(ValueError): _channel_public(bad, self.binding['channel_spki_digest'], auth)
        with self.assertRaises(ValueError): _channel_public(raw, self.binding['channel_spki_digest'], '0'*64)

    def test_boot_aggregate_must_match_approved_boot_pcrs(self):
        p = copy.deepcopy(self.proof)
        p['enrollment']['payload']['ima_files']['boot_aggregate'] = '0'*64
        self.resign(p)
        with self.assertRaises(CustodyDenied): self.verify(p)
