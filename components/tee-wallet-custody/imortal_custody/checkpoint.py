"""Independent durable checkpoint authority and public signed protocol.

A production witness is an independently authenticated monotonic authority.
Development mode is explicit and never sufficient production rollback evidence.
No HTTP enrollment/reset operation exists. Every response is challenge-bound.
"""
import secrets
import threading
import time
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .private_sqlite import connect_private
# Compatibility export; client-only consumers import the verifier-only module.
from .I_Mortal_checkpoint_client import SignedCheckpointClient, head, _same_checkpoint_port
import base64

b64=lambda v:base64.urlsafe_b64encode(v).decode().rstrip('=')


class CheckpointStore:
    def __init__(self,path,*,create=False,witness=None,development_mode=False):
        if witness is None and development_mode is not True:
            raise CustodyDenied('MONOTONIC_WITNESS_REQUIRED')
        self.db=connect_private(path,create=create);self.witness=witness;self.lock=threading.RLock()
        if create:self.db.executescript('CREATE TABLE IF NOT EXISTS checkpoints(stream TEXT PRIMARY KEY,sequence INTEGER NOT NULL,head TEXT NOT NULL); CREATE TABLE IF NOT EXISTS history(stream TEXT NOT NULL,sequence INTEGER NOT NULL,previous TEXT NOT NULL,head TEXT NOT NULL,PRIMARY KEY(stream,sequence)); CREATE TABLE IF NOT EXISTS pending_advances(stream TEXT PRIMARY KEY,sequence INTEGER NOT NULL,head TEXT NOT NULL);')
    def enroll(self,stream,initial):
        # Operator-only bootstrap, never reachable through protocol.handle.
        stream=snapshot_public_json(stream);hex_digest(stream);h=head(initial)
        if h['sequence']!=0:raise CustodyDenied('INITIAL_CHECKPOINT_REQUIRED')
        with self.lock:
            if self.witness is not None and head(self.witness.read(stream))!=h:raise CustodyDenied('WITNESS_ENROLLMENT_REQUIRED')
            try:self.db.execute('INSERT INTO checkpoints VALUES(?,?,?)',(stream,0,h['head']))
            except Exception:raise CustodyDenied('CHECKPOINT_ALREADY_ENROLLED') from None
    def _read(self,stream):
        try:pending=self.db.execute('SELECT 1 FROM pending_advances WHERE stream=?',(stream,)).fetchone()
        except Exception:raise CustodyDenied('CHECKPOINT_RECONCILIATION_REQUIRED') from None
        if pending is not None:raise CustodyDenied('CHECKPOINT_RECONCILIATION_REQUIRED')
        row=self.db.execute('SELECT sequence,head FROM checkpoints WHERE stream=?',(stream,)).fetchone()
        if row is None:raise CustodyDenied('UNKNOWN_CHECKPOINT_STREAM')
        current=head({'sequence':row[0],'head':row[1]})
        if self.witness is not None and head(self.witness.read(stream))!=current:raise CustodyDenied('CHECKPOINT_ROLLBACK_OR_UNCERTAIN')
        return current
    def read(self,stream):
        stream=snapshot_public_json(stream);hex_digest(stream)
        with self.lock:return self._read(stream)
    def compare_and_swap(self,stream,expected,new):
        stream=snapshot_public_json(stream);hex_digest(stream);expected=head(expected);new=head(new)
        if new['sequence']!=expected['sequence']+1 or new['head']==expected['head']:raise CustodyDenied('INVALID_CHECKPOINT_ADVANCE')
        with self.lock:
            try:
                self.db.execute('BEGIN IMMEDIATE')
                current=self._read(stream)
                if current!=expected:self.db.execute('ROLLBACK');return False
                self.db.execute('INSERT INTO history VALUES(?,?,?,?)',(stream,new['sequence'],expected['head'],new['head']))
                self.db.execute('UPDATE checkpoints SET sequence=?,head=? WHERE stream=?',(new['sequence'],new['head'],stream))
                self.db.execute('INSERT INTO pending_advances VALUES(?,?,?)',(stream,new['sequence'],new['head']))
                self.db.execute('COMMIT')
                if self.witness is not None:
                    if self.witness.compare_and_swap(stream,expected,new) is not True:
                        raise CustodyDenied('CHECKPOINT_ADVANCE_UNCERTAIN')
                    # A positive CAS result alone is not confirmation that the
                    # independent witness now exposes this exact checkpoint.
                    if head(self.witness.read(stream))!=new:
                        raise CustodyDenied('CHECKPOINT_ADVANCE_UNCERTAIN')
                # Clear only this confirmed advance, atomically with readback.
                # Pre-commit cleanup failures roll back the deletion. Ambiguous
                # commit acknowledgement still requires independent reconciliation.
                self.db.execute('BEGIN IMMEDIATE')
                removed=self.db.execute('DELETE FROM pending_advances WHERE stream=? AND sequence=? AND head=?',(stream,new['sequence'],new['head'])).rowcount
                if removed!=1 or self.db.execute('SELECT 1 FROM pending_advances WHERE stream=?',(stream,)).fetchone() is not None:
                    raise CustodyDenied('CHECKPOINT_ADVANCE_UNCERTAIN')
                self.db.execute('COMMIT')
                return True
            except CustodyDenied:
                if self.db.in_transaction:self.db.execute('ROLLBACK')
                raise
            except Exception:
                if self.db.in_transaction:self.db.execute('ROLLBACK')
                raise CustodyDenied('CHECKPOINT_ADVANCE_UNCERTAIN') from None
    def close(self):self.db.close()

class CheckpointProtocol:
    def __init__(self,*,store,signer,clients,clock):
        self.store=store;self.signer=signer;self.clients={k:frozenset(v) for k,v in clients.items()};self.clock=clock
        self._clock_lock=threading.Lock();self._last_clock=-1
    def _now(self):
        value=self.clock()
        if type(value) is not int or not 0<=value<2**63-15:
            raise CustodyDenied('CHECKPOINT_TIME_DENIED')
        with self._clock_lock:
            if value<self._last_clock:
                raise CustodyDenied('CHECKPOINT_TIME_DENIED')
            self._last_clock=value
        return value
    def handle(self,request,peer_fingerprint):
        require_accepted_treasury_jit_signing()
        try:
            request,peer_fingerprint=snapshot_public_json([request,peer_fingerprint])
            hex_digest(peer_fingerprint)
            if type(request) is not dict or set(request)-{'protocol','operation','stream','nonce','expected','next'} or request.get('protocol')!='imortal-checkpoint-v1':raise ValueError()
            nonce=hex_digest(request.get('nonce'));stream=hex_digest(request.get('stream'))
            if peer_fingerprint not in self.clients or stream not in self.clients[peer_fingerprint]:raise ValueError()
            op=request.get('operation')
            # Validate authority time before any store read/CAS side effect.
            self._now()
            if op=='read' and set(request)=={'protocol','operation','stream','nonce'}:result=self.store.read(stream)
            elif op=='cas' and set(request)=={'protocol','operation','stream','nonce','expected','next'}:result=self.store.compare_and_swap(stream,request['expected'],request['next'])
            else:raise ValueError()
            now=self._now()
            payload={'protocol':'imortal-checkpoint-receipt-v1','operation':op,'stream':stream,'nonce':nonce,'request_digest':digest(request),'issued_at':now,'expires_at':now+15,'result':result}
            sig=self.signer.sign(canonical(payload))
            if not isinstance(sig,bytes) or len(sig)!=64:raise ValueError()
            return {'payload':payload,'signature':b64(sig)}
        except Exception:raise CustodyDenied('CHECKPOINT_REQUEST_DENIED_OR_UNCERTAIN') from None




