"""Strict TPM2/IMA measured-workload proof for an independently enrolled SNP VM.

RSA v1/v2 use RSA3072+ RSASSA/SHA256 quotes and certify attestations.
Explicit v3 uses P-384/SHA384 AK and channel signatures; Names and PCR bank
remain SHA256. No profile is selected from untrusted submitted evidence.
The explicitly enrolled v2 TLS channel uses RSA-PSS/SHA256 with a 32-byte salt;
legacy v1 channel enrollment remains separate and cannot select TLS v2 implicitly.
Trust is NOT learned from submitted certificates, inventory or hashes. The AK,
its approved origin and same-VM SNP report ID require signed independent
bootstrap enrollment. Google host-managed vTPM enrollment requires the explicitly selected
google-vtpm-plus-snp trust model; it is not silently treated as provider-excluded. No bootstrap issuer or production acceptance shortcut is implemented.
"""
import base64
import hashlib
import struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ed25519, ec, utils
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from .attestation import decode64

MAX = 1024 * 1024
PCRS = tuple(range(11))
LEGACY_CHANNEL = 'tpm-rsassa-sha256-v1'
TLS13_CHANNEL = 'tpm-rsapss-sha256-v2'
P384_CHANNEL = 'tpm-ecdsa-p384-sha384-v3'
P384_CREATION_CHANNEL = 'tpm-ecdsa-p384-creation-v4'

def _ecc(profile):
    return profile in (P384_CHANNEL,P384_CREATION_CHANNEL)

def _version(profile):
    return {LEGACY_CHANNEL:'v1',TLS13_CHANNEL:'v2',P384_CHANNEL:'v3',P384_CREATION_CHANNEL:'v4'}[profile]

def _p384(raw):
    key=serialization.load_der_public_key(raw)
    if not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP384R1):raise ValueError()
    if key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=raw:raise ValueError()
    return key

def _ak(raw,profile):
    return _p384(raw) if _ecc(profile) else _rsa(raw)

def _p384_signature(key,message,raw):
    r=_Reader(raw)
    if r.number('H')!=0x0018 or r.number('H')!=0x000c:raise ValueError()
    values=[r.sized(limit=48),r.sized(limit=48)];r.end()
    if any(len(v)!=48 for v in values):raise ValueError()
    key.verify(utils.encode_dss_signature(*(int.from_bytes(v,'big') for v in values)),message,ec.ECDSA(hashes.SHA384()))


class _Reader:
    def __init__(self, raw, endian='>'):
        if type(raw) is not bytes or len(raw) > MAX:
            raise ValueError()
        self.raw, self.pos, self.endian = raw, 0, endian

    def take(self, n):
        if type(n) is not int or n < 0 or self.pos + n > len(self.raw):
            raise ValueError()
        out = self.raw[self.pos:self.pos+n]
        self.pos += n
        return out

    def number(self, code):
        return struct.unpack(self.endian+code, self.take(struct.calcsize(code)))[0]

    def sized(self, code='H', limit=4096):
        n = self.number(code)
        if n > limit:
            raise ValueError()
        return self.take(n)

    def end(self):
        if self.pos != len(self.raw):
            raise ValueError()


def _b64(s, limit=MAX):
    if type(s) is not str or len(s) > (limit+2)//3*4:
        raise ValueError()
    raw = base64.b64decode(s, validate=True)
    if len(raw) > limit or base64.b64encode(raw).decode() != s:
        raise ValueError()
    return raw


def _rsa(raw):
    key = serialization.load_der_public_key(raw)
    if not isinstance(key, rsa.RSAPublicKey) or not 3072 <= key.key_size <= 4096 or key.public_numbers().e != 65537:
        raise ValueError()
    if key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != raw:
        raise ValueError()
    return key


def _signature(key, message, raw):
    r = _Reader(raw)
    if r.number('H') != 0x0014 or r.number('H') != 0x000b:  # RSASSA / SHA256
        raise ValueError()
    sig = r.sized(limit=512)
    r.end()
    key.verify(sig, message, padding.PKCS1v15(), hashes.SHA256())


def _attest(raw, kind, nonce, qualified_signer):
    r = _Reader(raw)
    if r.number('I') != 0xff544347 or r.number('H') != kind:
        raise ValueError()
    if r.sized(limit=68).hex() != qualified_signer or r.sized(limit=64) != nonce:
        raise ValueError()
    clock, resets, restarts, safe = r.number('Q'), r.number('I'), r.number('I'), r.number('B')
    if safe != 1:
        raise ValueError()
    r.number('Q')  # firmwareVersion; authenticated but not a TCB substitute
    return r, (clock, resets, restarts)


def _channel_public(raw, expected_spki, expected_auth_policy, *, channel_profile=LEGACY_CHANNEL):
    """Decode a deliberately narrow TPMT_PUBLIC RSA signing-key profile.

    fixedTPM/fixedParent/sensitiveDataOrigin, adminWithPolicy, sign; no auth bypass,
    decrypt, unrestricted key duplication or externally supplied private key.
    The enrolled PolicyPCR digest must cover the approved immutable boot policy.
    """
    r = _Reader(raw)
    if (r.number('H'), r.number('H')) != (0x0023 if _ecc(channel_profile) else 0x0001, 0x000b):
        raise ValueError()
    if r.number('I') != 0x000400b2:  # fixedTPM|fixedParent|sensitiveDataOrigin|adminWithPolicy|sign
        raise ValueError()
    if r.sized(limit=32).hex() != expected_auth_policy:
        raise ValueError()
    if type(channel_profile) is not str or channel_profile not in (LEGACY_CHANNEL,TLS13_CHANNEL,P384_CHANNEL,P384_CREATION_CHANNEL):
        raise ValueError()
    if _ecc(channel_profile):
        if tuple(r.number('H') for _ in range(5))!=(0x0010,0x0018,0x000c,0x0004,0x0010):raise ValueError()
        coords=[r.sized(limit=48),r.sized(limit=48)];r.end()
        if any(len(v)!=48 for v in coords):raise ValueError()
        key=ec.EllipticCurvePublicNumbers(*(int.from_bytes(v,'big') for v in coords),ec.SECP384R1()).public_key()
    else:
        scheme=0x0016 if channel_profile==TLS13_CHANNEL else 0x0014
        if r.number('H') != 0x0010 or r.number('H') != scheme or r.number('H') != 0x000b:
            raise ValueError()  # null symmetric / explicitly enrolled scheme / SHA256
        bits, exponent = r.number('H'), r.number('I')
        modulus = r.sized(limit=512)
        r.end()
        if bits not in (3072, 4096) or exponent not in (0, 65537) or len(modulus)*8 != bits or not modulus[0] & 128:
            raise ValueError()
        key = rsa.RSAPublicNumbers(65537, int.from_bytes(modulus, 'big')).public_key()
    spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(spki).hexdigest() != expected_spki:
        raise ValueError()
    return key, b'\x00\x0b'+hashlib.sha256(raw).digest()


def channel_pcr_policy(boot_pcrs):
    # TPM2 PolicyPCR(SHA256 PCR0..9), then PolicyCommandCode(Sign).
    selection = struct.pack('>IHB', 1, 0x000b, 3)+b'\xff\x03\x00'
    pcr_digest = hashlib.sha256(b''.join(bytes.fromhex(hex_digest(boot_pcrs[str(i)])) for i in range(10))).digest()
    policy = hashlib.sha256(bytes(32)+struct.pack('>I', 0x0000017f)+selection+pcr_digest).digest()
    return hashlib.sha256(policy+struct.pack('>II', 0x0000016c, 0x0000015d)).hexdigest()


def _ima(raw, approved, required_path):
    """Replay bounded Linux binary ima-ng events into SHA256 PCR10.

    Every loaded file path/digest must be approved; violation/legacy/other-hash
    templates, truncated logs and omitted signer measurements are rejected.
    Runtime appraisal/immutable mount enforcement remains a bootstrap requirement.
    """
    r = _Reader(raw, '<')
    pcr, seen, count = bytes(32), set(), 0
    while r.pos < len(raw):
        count += 1
        if count > 16384 or r.number('I') != 10:
            raise ValueError()
        sha1 = r.take(20)
        if r.sized('I', 32).rstrip(b'\0') != b'ima-ng':
            raise ValueError()
        template = r.sized('I', 16384)
        if hashlib.sha1(template).digest() != sha1:
            raise ValueError()
        t = _Reader(template, '<')
        measured = t.sized('I', 72)
        path = t.sized('I', 4096)
        t.end()
        if len(measured) != 40 or measured[:8] != b'sha256:\0' or not path.endswith(b'\0') or b'\0' in path[:-1]:
            raise ValueError()
        path = path[:-1].decode('utf-8', 'strict')
        if (count == 1) != (path == 'boot_aggregate') or approved.get(path) != measured[8:].hex():
            raise ValueError()
        seen.add(path)
        pcr = hashlib.sha256(pcr+hashlib.sha256(template).digest()).digest()
    if required_path not in seen:
        raise ValueError()
    return pcr


class SignedWorkloadEnrollment:
    """Verify independently issued bootstrap acceptance, never create it.

    Current authority must revoke enrollment on reboot, rollback, boot-policy
    changes, or loss of protected AK provenance. A software fixture can test
    parsing/signatures but cannot establish this enrollment on real hardware.
    """
    def __init__(self, *, public_key=None, current, signature_profile=None, trust_model='independent-snp-bootstrap', channel_profile=LEGACY_CHANNEL):
        from .I_Mortal_public_signature_profile import P256SignatureProfile
        if signature_profile is not None:
            if public_key is not None or type(signature_profile) is not P256SignatureProfile or signature_profile.role != 'release':
                raise CustodyDenied('INDEPENDENT_BOOTSTRAP_AUTHORITY_REQUIRED')
            self.key = signature_profile
        else:
            self.key = ed25519.Ed25519PublicKey.from_public_bytes(public_key)
        if not callable(current):
            raise CustodyDenied('CURRENT_BOOTSTRAP_AUTHORITY_REQUIRED')
        if trust_model not in ('independent-snp-bootstrap', 'google-vtpm-plus-snp'):
            raise CustodyDenied('EXPLICIT_SNP_BOOTSTRAP_TRUST_REQUIRED')
        self.trust_model = trust_model
        self.current = current
        if type(channel_profile) is not str or channel_profile not in (LEGACY_CHANNEL,TLS13_CHANNEL,P384_CHANNEL,P384_CREATION_CHANNEL):
            raise CustodyDenied('EXPLICIT_CHANNEL_SIGNATURE_PROFILE_REQUIRED')
        self.channel_profile=channel_profile
        self._configuration=(self.key,self.current,self._shape())

    def _shape(self):
        return (self.trust_model,self.channel_profile,tuple(getattr(self.key,k,None) for k in ('role','version','fingerprint')))

    def _profile(self):
        if self.key is not self._configuration[0] or self.current is not self._configuration[1] or self._shape()!=self._configuration[2]:
            raise ValueError()

    def verify(self, record, *, binding, hardware, now):
        try:
            self._profile()
            record,binding,hardware=snapshot_public_json([record,binding,hardware])
            if type(binding) is not dict or type(hardware) is not dict or type(now) is not int or not 0<=now<2**63:
                raise ValueError()
            if type(record) is not dict or set(record) != {'payload', 'signature'}:
                raise ValueError()
            p = record['payload']
            if type(p) is not dict or type(record['signature']) is not str or len(record['signature'])!=86 or len(canonical(p)) > 131072:
                raise ValueError()
            self.key.verify(decode64(record['signature']), canonical(p))
            fields = {'protocol', 'policy_digest', 'workload_digest', 'snp_report_id', 'ak_spki_b64', 'ak_qualified_name', 'ak_origin', 'bootstrap_acceptance_digest', 'boot_pcrs', 'ima_files', 'signer_path', 'channel_auth_policy', 'reset_count', 'restart_count', 'issued_at', 'expires_at'}
            version=_version(self.channel_profile)
            if version!='v1':
                fields.add('channel_signature_profile')
                if p.get('channel_signature_profile')!=self.channel_profile:raise ValueError()
            if version=='v4':
                fields.add('channel_creation_hash')
                if hex_digest(p.get('channel_creation_hash'))=='0'*64:raise ValueError()
            if set(p) != fields or p['protocol'] != 'imortal-snp-workload-enrollment-'+version or p['ak_origin'] != ('google-host-managed-vtpm' if self.trust_model == 'google-vtpm-plus-snp' else 'snp-protected-bootstrap'):
                raise ValueError()
            for k in ('policy_digest', 'workload_digest'):
                if hex_digest(p[k]) != binding[k]:
                    raise ValueError()
            hex_digest(p['bootstrap_acceptance_digest']); hex_digest(p['channel_auth_policy'])
            if hex_digest(p['snp_report_id']) != hardware['snp_report_id'] or p['snp_report_id'] == '0'*64:
                raise ValueError()
            if any(type(p[k]) is not int for k in ('issued_at', 'expires_at', 'reset_count', 'restart_count')) or type(now) is not int or not p['issued_at'] <= now < p['expires_at'] or not 0 <= p['reset_count'] < 2**32 or not 0 <= p['restart_count'] < 2**32:
                raise ValueError()
            if type(p['boot_pcrs']) is not dict or set(p['boot_pcrs']) != {str(i) for i in range(10)}:
                raise ValueError()
            for x in p['boot_pcrs'].values():
                hex_digest(x)
            if p['channel_auth_policy'] != channel_pcr_policy(p['boot_pcrs']):
                raise ValueError()
            boot_aggregate = hashlib.sha256(b''.join(bytes.fromhex(p['boot_pcrs'][str(i)]) for i in range(10))).hexdigest()
            if p['ima_files'].get('boot_aggregate') != boot_aggregate:
                raise ValueError()
            if type(p['ima_files']) is not dict or not 1 <= len(p['ima_files']) <= 2048 or p['signer_path'] not in p['ima_files']:
                raise ValueError()
            for path, h in p['ima_files'].items():
                if not isinstance(path, str) or (path != 'boot_aggregate' and (not path.startswith('/') or '\0' in path or any(x in ('.', '..', '') for x in path.split('/')[1:]))):
                    raise ValueError()
                hex_digest(h)
            if type(p['ak_qualified_name']) is not str or len(p['ak_qualified_name']) != 68 or bytes.fromhex(p['ak_qualified_name'])[:2] != b'\x00\x0b':
                raise ValueError()
            _ak(_b64(p['ak_spki_b64'], 1024),self.channel_profile)
            if self.current(digest(p), p['bootstrap_acceptance_digest'], now) is not True:
                raise ValueError()
            self._profile()
            return p
        except Exception:
            raise CustodyDenied('MEASURED_BOOTSTRAP_ENROLLMENT_REJECTED') from None


class MeasuredWorkloadProof:
    def __init__(self, *, enrollment):
        if not isinstance(enrollment, SignedWorkloadEnrollment):
            raise CustodyDenied('SIGNED_BOOTSTRAP_ENROLLMENT_REQUIRED')
        self.enrollment = enrollment

    def verify(self, proof, *, binding, hardware, now):
        try:
            self.enrollment._profile()
            proof,binding,hardware=snapshot_public_json([proof,binding,hardware])
            if type(binding) is not dict or type(hardware) is not dict or type(now) is not int or not 0<=now<2**63:
                raise ValueError()
            version=_version(self.enrollment.channel_profile)
            fields = {'protocol', 'enrollment', 'quote_b64', 'quote_signature_b64', 'pcrs', 'ima_log_b64', 'channel_public_b64', 'certify_b64', 'certify_signature_b64', 'channel_signature_b64'}
            if type(proof) is not dict or set(proof) != fields or proof['protocol'] != 'imortal-snp-measured-workload-'+version or len(canonical(proof)) > 2*MAX:
                raise ValueError()
            p = self.enrollment.verify(proof['enrollment'], binding=binding, hardware=hardware, now=now)
            # Quote and certify both bind the exact hardware report and request.
            commitment = canonical({'protocol': 'imortal-snp-workload-proof-'+version, 'binding': binding, 'report_sha256': hex_digest(hardware['report_sha256'])})
            nonce = hashlib.sha256(commitment).digest()
            ak = _ak(_b64(p['ak_spki_b64'], 1024),self.enrollment.channel_profile)
            verify_signature=_p384_signature if version in ('v3','v4') else _signature
            quote = _b64(proof['quote_b64'], 4096)
            verify_signature(ak, quote, _b64(proof['quote_signature_b64'], 1024))
            q, clock = _attest(quote, 0x8018, nonce, p['ak_qualified_name'])
            if clock[1:] != (p['reset_count'], p['restart_count']):
                raise ValueError()
            if q.number('I') != 1 or q.number('H') != 0x000b or q.number('B') != 3 or q.take(3) != b'\xff\x07\x00':
                raise ValueError()  # exact SHA256 PCRs 0..10
            pcr_digest = q.sized(limit=48 if version in ('v3','v4') else 32)
            q.end()
            pcrs = proof['pcrs']
            if type(pcrs) is not dict or set(pcrs) != {str(i) for i in PCRS}:
                raise ValueError()
            values = [bytes.fromhex(hex_digest(pcrs[str(i)])) for i in PCRS]
            if (hashlib.sha384 if version in ('v3','v4') else hashlib.sha256)(b''.join(values)).digest() != pcr_digest:
                raise ValueError()
            if any(pcrs[k] != v for k, v in p['boot_pcrs'].items()):
                raise ValueError()
            if _ima(_b64(proof['ima_log_b64']), p['ima_files'], p['signer_path']) != values[-1]:
                raise ValueError()
            channel, name = _channel_public(_b64(proof['channel_public_b64'], 2048), binding['channel_spki_digest'], p['channel_auth_policy'],channel_profile=self.enrollment.channel_profile)
            certify = _b64(proof['certify_b64'], 4096)
            verify_signature(ak, certify, _b64(proof['certify_signature_b64'], 1024))
            c, certified_clock = _attest(certify, 0x801a if version=='v4' else 0x8017, nonce, p['ak_qualified_name'])
            if certified_clock[1:] != clock[1:] or c.sized(limit=68) != name:
                raise ValueError()
            certified_detail=c.sized(limit=68)
            if (version=='v4' and certified_detail!=bytes.fromhex(p['channel_creation_hash'])) or not certified_detail:
                raise ValueError()
            c.end()
            signature_padding=padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32) if version=='v2' else padding.PKCS1v15()
            if version in ('v3','v4'):
                raw=_b64(proof['channel_signature_b64'],104)
                if utils.encode_dss_signature(*utils.decode_dss_signature(raw))!=raw:raise ValueError()
                channel.verify(raw,commitment,ec.ECDSA(hashes.SHA384()))
            else:
                channel.verify(_b64(proof['channel_signature_b64'], 512), commitment, signature_padding, hashes.SHA256())
            self.enrollment.verify(proof['enrollment'], binding=binding, hardware=hardware, now=now)
            return {'binding_digest': digest(binding), 'workload_digest': p['workload_digest'], 'channel_spki_digest': binding['channel_spki_digest']}
        except Exception:
            raise CustodyDenied('SNP_MEASURED_WORKLOAD_PROOF_REJECTED') from None
