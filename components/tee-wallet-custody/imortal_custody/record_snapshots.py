"""Non-destructive logical backups/restores of independently anchored ciphertext.

Copies validated encrypted events, never arbitrary SQLite pages or wallet keys.
Restore refuses an existing destination and rejects snapshots older than the
independent checkpoint. No authority reset, automatic retry or key export.
"""
import hashlib
from pathlib import Path
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json,snapshot_public_json
from .journal import AuthorizationJournal
from .private_sqlite import connect_private

class VerifiedRecordSnapshots:
    def __init__(self,*,journal,authority=None):self.journal=journal;self.authority=authority
    def describe(self,*,destination,action='backup'):
        if type(action) is not str or action not in ('backup','restore'):raise CustodyDenied('INVALID_SNAPSHOT_ACTION')
        if type(destination) not in (str,type(Path())):raise CustodyDenied('PRIVATE_SNAPSHOT_DESTINATION_REQUIRED')
        target=Path(destination)
        if not target.is_absolute() or target.parent.resolve()!=target.parent:raise CustodyDenied('PRIVATE_SNAPSHOT_DESTINATION_REQUIRED')
        destination_ref=digest({'absolute_destination':str(target)})
        sequence,head,_=self.journal._current()
        return {'protocol':'imortal-private-record-snapshot-v1','action':action,'destination_ref':hex_digest(destination_ref),'stream':self.journal.stream,'sequence':sequence,'head':head}
    @staticmethod
    def _event(event):
        event=snapshot_public_json(event)
        if type(event) is not dict:raise ValueError()
        if event.get('state')=='private-record':
            if set(event)!={'request_id','request_digest','state','revision','envelope'}:raise ValueError()
            envelope=event['envelope']
            if set(envelope)!={'format','tenant_ref','record_ref','key_ref','revision','nonce','ciphertext'} or digest(envelope)!=event['request_digest']:raise ValueError()
            if (type(envelope['format'])is not int or envelope['format']!=1
                    or type(envelope['revision'])is not int
                    or envelope['revision']!=event['revision']):raise ValueError()
            import base64,uuid
            for name in ('tenant_ref','record_ref','key_ref'):
                if str(uuid.UUID(envelope[name]))!=envelope[name]:raise ValueError()
            nonce=base64.b64decode(envelope['nonce'],validate=True);cipher=base64.b64decode(envelope['ciphertext'],validate=True)
            if len(nonce)!=12 or not 1040<=len(cipher)<=66576 or (len(cipher)-16)%1024:raise ValueError()
        elif event.get('state')=='private-record-deleted':
            if set(event)!={'request_id','request_digest','state','revision'}:raise ValueError()
        else:raise ValueError()
        hex_digest(event['request_id']);hex_digest(event['request_digest'])
        if type(event['revision'])is not int or not 1<=event['revision']<2**63:raise ValueError()
    def create(self,plan,destination,*,challenge,root_receipt):
        # No plaintext key or source-file path can be selected by the request.
        try:
            plan,challenge,root_receipt=snapshot_public_json([plan,challenge,root_receipt])
            if type(destination) not in (str,type(Path())):raise ValueError()
            if self.authority is None or plan!=self.describe(destination=destination,action=plan['action']):raise ValueError()
            if challenge['scope']['operation']!='record.'+plan['action']:raise ValueError()
            if self.journal.db.in_transaction:raise ValueError()
            target=Path(destination)
            if target.exists() or target.is_symlink():raise ValueError()
        except Exception:raise CustodyDenied('SNAPSHOT_AUTHORIZATION_REQUIRED') from None
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        db=None;created=False
        try:
            self.authority.revalidate(operation)
            db=connect_private(target,create=True,exclusive=True);created=True
            db.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL,head TEXT NOT NULL)')
            db.execute('BEGIN IMMEDIATE');count=0
            # SELECT takes a consistent SQLite read snapshot. The destination is
            # a newly constructed database, excluding free pages/other tables.
            for seq,payload,head in self.journal.db.execute('SELECT seq,payload,head FROM events ORDER BY seq'):
                if count%64==0:self.authority.revalidate(operation)
                if len(payload)>100000:raise ValueError()
                event=strict_json(payload);self._event(event)
                db.execute('INSERT INTO events VALUES(?,?,?)',(seq,canonical(event).decode('ascii'),head));count+=1
                if count>100000:raise ValueError()
            db.execute('COMMIT');db.execute('PRAGMA wal_checkpoint(TRUNCATE)');db.close();db=None
            # Verifies the entire hash chain against the current independent
            # checkpoint. Concurrent source advancement invalidates this plan.
            verified=AuthorizationJournal(target,stream=plan['stream'],anchor=self.journal.anchor)
            try:
                sequence,head,_=verified._current()
                if (sequence,head)!=(plan['sequence'],plan['head']):raise ValueError()
            finally:verified.close()
            if self.describe(destination=destination,action=plan['action'])!=plan:raise ValueError()
            with target.open('rb') as file:checksum=hashlib.file_digest(file,'sha256').hexdigest()
            result={'protocol':'imortal-private-record-snapshot-result-v1','action':plan['action'],'stream':plan['stream'],'sequence':sequence,'head':head,'file_digest':checksum,'events':count,'wallet_keys_exported':False}
            self.authority.finish(operation,result_digest=digest(result))
            return result
        except Exception:
            if db is not None:db.close()
            if created:
                for path in (target,Path(str(target)+'-wal'),Path(str(target)+'-shm')):
                    try:path.unlink(missing_ok=True)
                    except OSError:pass
            try:self.authority.finish(operation)
            except Exception:pass
            raise CustodyDenied('SNAPSHOT_OUTCOME_UNCERTAIN_DO_NOT_RETRY') from None
