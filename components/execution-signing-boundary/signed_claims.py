"""Public-key-only verifier for independently committed execution claims.

Proposed client protocol, not a deployed durable claim/checkpoint service.
Transport must be independently authenticated, fixed-endpoint and bounded before
allocation. No HTTP client, listener, private key, key discovery or retry here.
"""
import hashlib
import math
import secrets
import threading
from imortal_custody.common import CustodyDenied,canonical,hex_digest,strict_json
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from imortal_custody.kms_resource import VERSION
from execution_scope_schema import AUTH_FIELDS,MANUAL_ACTIONS

from public_verification import ORDER,_public,_signature

class SignedExecutionClaimClient:
    """Callable matches ExecutionHsmSigner.claim_signing; verifies two receipts."""
    __slots__=('_invoke',)
    def __init__(self,*,account_ref,key_fingerprint,key_version,role,policy_digest,client_binding_digest,
                 claim_public_der,checkpoint_public_der,claim_epoch,checkpoint_epoch,
                 minimum_revision,exchange,clock,monotonic):
        try:
            for value in (account_ref,key_fingerprint,policy_digest,client_binding_digest):
                if type(value) is not str or hex_digest(value)=='0'*64:raise ValueError()
            if (type(key_version) is not str or not 1<=len(key_version)<=1024 or not VERSION.fullmatch(key_version) or type(role) is not str or role!='gateway'
                or any(type(n) is not int or not 1<=n<2**63 for n in (claim_epoch,checkpoint_epoch,minimum_revision))
                or not all(callable(f) for f in (exchange,clock,monotonic))
                or type(claim_public_der) is not bytes or type(checkpoint_public_der) is not bytes or claim_public_der==checkpoint_public_der):raise ValueError()
            claim_key=_public(claim_public_der);checkpoint_key=_public(checkpoint_public_der)
            stream=hashlib.sha256(canonical(dict(protocol='imortal-execution-claim-stream-v2',account_ref=account_ref,
                key_fingerprint=key_fingerprint,key_version=key_version,role=role,policy_digest=policy_digest,client_binding_digest=client_binding_digest))).hexdigest()
            lock=threading.Lock();attempted=set();last_revision=minimum_revision-1;last_head=None;last_trusted=-1
            def invoke(account,fingerprint,authorization,message_digest):
                require_accepted_treasury_jit_signing()
                nonlocal last_revision,last_head,last_trusted
                if not lock.acquire(blocking=False):raise CustodyDenied('SIGNED_EXECUTION_CLAIM_DENIED_OR_UNCERTAIN')
                try:
                    if (type(account) is not str or account!=account_ref or type(fingerprint) is not str or fingerprint!=key_fingerprint
                        or type(message_digest) is not bytes or len(message_digest)!=32 or type(authorization) is not dict):raise ValueError()
                    context=authorization.copy()
                    if any(type(k) is not str or type(v) is not str for k,v in context.items()) or set(context)!=AUTH_FIELDS or context['action'] not in MANUAL_ACTIONS:raise ValueError()
                    for k,v in context.items():
                        if k not in ('key_version','role','action'):hex_digest(v)
                    expected=dict(account_ref=account_ref,key_fingerprint=key_fingerprint,key_version=key_version,
                        role=role,policy_digest=policy_digest,signing_digest=message_digest.hex())
                    if any(context[k]!=v for k,v in expected.items()):raise ValueError()
                    reference=context['request_ref']
                    if reference in attempted or len(attempted)>=1024:raise ValueError()
                    started=monotonic();previous=started
                    if type(started) not in (int,float) or not math.isfinite(started) or started<0:raise ValueError()
                    def _budget():
                        nonlocal previous,last_trusted
                        tick=monotonic();now=clock()
                        if (type(tick) not in (int,float) or not math.isfinite(tick) or tick<previous or tick-started>=5
                            or type(now) is not int or not 0<=now<2**63 or now<last_trusted):raise ValueError()
                        previous=tick;last_trusted=now;return now
                    _budget()
                    # Attempt latch BEFORE transport; uncertainty never refunds it.
                    # Local latch is not durable; service must enforce replay after
                    # process restart and across instances independently.
                    attempted.add(reference)
                    request=dict(protocol='imortal-execution-signing-claim-v2',nonce=secrets.token_hex(32),
                        client_binding_digest=client_binding_digest,authorization=context,
                        minimum_revision=max(minimum_revision,last_revision+1),claim_epoch=claim_epoch,checkpoint_epoch=checkpoint_epoch)
                    wire=canonical(request)
                    if len(wire)>8192:raise ValueError()
                    raw=exchange(wire)
                    if type(raw) is not bytes or not 1<=len(raw)<=16384:raise ValueError()
                    envelope=strict_json(raw)
                    if type(envelope) is not dict or set(envelope)!={'payload','claim_signature','checkpoint_signature'} or canonical(envelope)!=raw:raise ValueError()
                    payload=envelope['payload']
                    fields={'protocol','request_digest','status','claim_epoch','checkpoint_epoch','issued_at','expires_at','checkpoint'}
                    if type(payload) is not dict or set(payload)!=fields:raise ValueError()
                    _signature(claim_key,envelope['claim_signature'],b'I-MORTAL:EXECUTION-CLAIM:V2\0',payload)
                    _signature(checkpoint_key,envelope['checkpoint_signature'],b'I-MORTAL:EXECUTION-CLAIM-CHECKPOINT:V2\0',payload)
                    if (payload['protocol']!='imortal-execution-signing-claim-receipt-v2' or payload['status']!='committed'
                        or payload['request_digest']!=hashlib.sha256(wire).hexdigest()
                        or type(payload['claim_epoch']) is not int or payload['claim_epoch']!=claim_epoch
                        or type(payload['checkpoint_epoch']) is not int or payload['checkpoint_epoch']!=checkpoint_epoch):raise ValueError()
                    checkpoint=payload['checkpoint'];checkpoint_fields={'stream_ref','revision','previous','head','operation_digest'}
                    if type(checkpoint) is not dict or set(checkpoint)!=checkpoint_fields:raise ValueError()
                    revision=checkpoint['revision']
                    if type(revision) is not int or not request['minimum_revision']<=revision<2**63 or checkpoint['stream_ref']!=stream:raise ValueError()
                    for name in ('stream_ref','previous','head','operation_digest'):
                        if type(checkpoint[name]) is not str:raise ValueError()
                        hex_digest(checkpoint[name])
                    operation=hashlib.sha256(canonical(dict(protocol='imortal-execution-claim-operation-v2',authorization=context))).hexdigest()
                    if checkpoint['operation_digest']!=operation:raise ValueError()
                    entry=dict(protocol='imortal-execution-claim-checkpoint-entry-v2',stream_ref=stream,revision=revision,
                        previous=checkpoint['previous'],operation_digest=operation)
                    if checkpoint['head']!=hashlib.sha256(canonical(entry)).hexdigest():raise ValueError()
                    # No fabricated extension proof for missing revisions.
                    if last_head is not None and (revision!=last_revision+1 or checkpoint['previous']!=last_head):raise ValueError()
                    now=_budget();issued=payload['issued_at'];expires=payload['expires_at']
                    if (type(issued) is not int or type(expires) is not int or not 0<=issued<=now<expires<2**63
                        or now-issued>5 or not 0<expires-issued<=15):raise ValueError()
                    last_revision=revision;last_head=checkpoint['head'];return True
                except Exception:raise CustodyDenied('SIGNED_EXECUTION_CLAIM_DENIED_OR_UNCERTAIN') from None
                finally:lock.release()
            self._invoke=invoke
        except Exception:raise CustodyDenied('SIGNED_EXECUTION_CLAIM_ENROLLMENT_REQUIRED') from None
    def __call__(self,account,fingerprint,authorization,message_digest):
        require_accepted_treasury_jit_signing()
        return self._invoke(account,fingerprint,authorization,message_digest)
