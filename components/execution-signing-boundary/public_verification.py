"""I_Mortal bounded public P-256 verification helpers; no signing/provider ports."""
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from imortal_custody.common import canonical

ORDER=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

def _public(der):
    if type(der) is not bytes or not 1<=len(der)<=4096:raise ValueError()
    key=serialization.load_der_public_key(der)
    if (not isinstance(key,ec.EllipticCurvePublicKey) or key.curve.name!='secp256r1'
        or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=der):raise ValueError()
    return key

def _signature(key,signature,domain,payload):
    if type(signature) is not str or len(signature)!=128:raise ValueError()
    raw=bytes.fromhex(signature)
    if raw.hex()!=signature:raise ValueError()
    r,s=int.from_bytes(raw[:32],'big'),int.from_bytes(raw[32:],'big')
    if not 0<r<ORDER or not 0<s<=ORDER//2:raise ValueError()
    key.verify(utils.encode_dss_signature(r,s),domain+canonical(payload),ec.ECDSA(hashes.SHA256()))
