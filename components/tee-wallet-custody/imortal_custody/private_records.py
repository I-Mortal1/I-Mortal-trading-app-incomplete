"""Ciphertext-only record boundary; provider database receives opaque envelopes.

Actual AEAD operations and authorization are injected protected native services.
No provider/key service is selected by a browser or by database metadata.
"""
import base64
import os
import struct
import uuid
from dataclasses import dataclass
from .common import CustodyDenied,canonical,strict_json,snapshot_public_json

@dataclass(frozen=True)
class RecordScope:
    tenant_ref:str
    record_ref:str
    key_ref:str
    revision:int
    purpose:str
    def validate(self):
        for value in (self.tenant_ref,self.record_ref,self.key_ref):
            if type(value) is not str or len(value)!=36 or str(uuid.UUID(value))!=value:raise CustodyDenied('OPAQUE_RECORD_REFERENCE_REQUIRED')
        if (type(self.revision)is not int or not 1<=self.revision<2**63
                or type(self.purpose)is not str or self.purpose not in ('profile','inference','transaction','connection')):
            raise CustodyDenied('INVALID_RECORD_SCOPE')
    def associated_data(self):
        self.validate()
        return canonical({'protocol':'imortal-private-record-v1',**self.__dict__})

def snapshot_record_scope(scope):
    """Detach exact reference-only scope fields, never key/credential material."""
    try:
        if type(scope) is not RecordScope:raise ValueError()
        data=snapshot_public_json({name:getattr(scope,name) for name in
            ('tenant_ref','record_ref','key_ref','revision','purpose')})
        result=RecordScope(**data);result.validate();return result
    except Exception:
        raise CustodyDenied('PLAIN_RECORD_SCOPE_REQUIRED') from None


class PrivateRecordCodec:
    def __init__(self,*,authorizer=None,cipher=None):self.authorizer=authorizer;self.cipher=cipher
    def _authorize(self,scope,operation):
        # Must recheck TEE/workload and authoritative tenant/version/key access.
        # None of these are database- or browser-supplied approval flags.
        try:
            scope.validate()
            if self.authorizer is None or self.cipher is None or self.authorizer.authorize(scope,operation) is not True:
                raise ValueError()
        except Exception:
            raise CustodyDenied('PROTECTED_RECORD_AUTHORIZATION_REQUIRED') from None
    def seal(self,scope,value):
        self._authorize(scope,'seal')
        data=canonical(value)
        if not isinstance(value,dict) or len(data)>65536:raise CustodyDenied('INVALID_PRIVATE_RECORD')
        # Do not persist wallet key material even as an application record.
        def check(v):
            if isinstance(v,dict):
                for k,item in v.items():
                    if k.lower().replace('-','_') in ('private_key','mnemonic','seed','wallet_private_key'):raise CustodyDenied('WALLET_KEY_STORAGE_FORBIDDEN')
                    check(item)
            elif isinstance(v,list):
                for item in v:check(item)
        check(value)
        length=((len(data)+4+1023)//1024)*1024
        framed=struct.pack('>I',len(data))+data+os.urandom(length-4-len(data))
        try:nonce,sealed=self.cipher.seal(scope,framed,scope.associated_data())
        except Exception:raise CustodyDenied('RECORD_ENCRYPTION_FAILED') from None
        if not isinstance(nonce,bytes) or len(nonce)!=12 or not isinstance(sealed,bytes) or len(sealed)!=length+16:
            raise CustodyDenied('INVALID_ENCRYPTED_ENVELOPE')
        self._authorize(scope,'seal')
        # Purpose stays inside the AAD known only to the protected application;
        # no email/name/address/plaintext lookup index leaves this boundary.
        return {'format':1,'tenant_ref':scope.tenant_ref,'record_ref':scope.record_ref,'key_ref':scope.key_ref,'revision':scope.revision,'nonce':base64.b64encode(nonce).decode(),'ciphertext':base64.b64encode(sealed).decode()}
    def open(self,scope,envelope):
        self._authorize(scope,'open')
        try:
            if set(envelope)!={'format','tenant_ref','record_ref','key_ref','revision','nonce','ciphertext'} or type(envelope['format'])is not int or envelope['format']!=1 or any(envelope[k]!=getattr(scope,k) for k in ('tenant_ref','record_ref','key_ref','revision')):
                raise ValueError()
            if len(envelope['ciphertext'])>100000 or len(envelope['nonce'])!=16:raise ValueError()
            nonce=base64.b64decode(envelope['nonce'],validate=True);sealed=base64.b64decode(envelope['ciphertext'],validate=True)
            if len(nonce)!=12 or len(sealed)<1040 or (len(sealed)-16)%1024:raise ValueError()
            framed=self.cipher.open(scope,nonce,sealed,scope.associated_data())
            n=struct.unpack('>I',framed[:4])[0]
            if not 0<n<=65536 or n>len(framed)-4:raise ValueError()
            result=strict_json(framed[4:4+n])
            if not isinstance(result,dict):raise ValueError()
        except Exception:raise CustodyDenied('RECORD_DECRYPTION_REJECTED') from None
        self._authorize(scope,'open')
        return result

class CiphertextPostgresRepository:
    """psycopg-3-style connection, provided only by the protected native host.

    Connection setup MUST enforce TLS verify-full and Entra workload credentials.
    Native authorization/rollback state is independent of PostgreSQL and RLS.
    """
    def __init__(self,connection,codec):self.connection=connection;self.codec=codec
    def save(self,scope,value,*,previous_revision):
        if type(previous_revision)is not int or previous_revision<0 or scope.revision!=previous_revision+1:
            raise CustodyDenied('INVALID_RECORD_REVISION')
        envelope=self.codec.seal(scope,value)
        try:
            with self.connection.transaction():
                self.connection.execute("SELECT set_config('imortal.tenant_ref',%s,true)",(scope.tenant_ref,))
                if previous_revision==0:
                    row=self.connection.execute('INSERT INTO imortal_private.records(tenant_ref,record_ref,key_ref,revision,nonce,ciphertext) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING revision',(scope.tenant_ref,scope.record_ref,scope.key_ref,scope.revision,base64.b64decode(envelope['nonce']),base64.b64decode(envelope['ciphertext']))).fetchone()
                else:
                    row=self.connection.execute('UPDATE imortal_private.records SET key_ref=%s,revision=%s,nonce=%s,ciphertext=%s WHERE tenant_ref=%s AND record_ref=%s AND revision=%s RETURNING revision',(scope.key_ref,scope.revision,base64.b64decode(envelope['nonce']),base64.b64decode(envelope['ciphertext']),scope.tenant_ref,scope.record_ref,previous_revision)).fetchone()
                if row is None or row[0]!=scope.revision:raise ValueError()
        except Exception:raise CustodyDenied('DATABASE_WRITE_UNCERTAIN_DO_NOT_RETRY') from None
        return {'record_ref':scope.record_ref,'revision':scope.revision}
    def read(self,scope):
        self.codec._authorize(scope,'open')
        try:
            with self.connection.transaction():
                self.connection.execute("SELECT set_config('imortal.tenant_ref',%s,true)",(scope.tenant_ref,))
                row=self.connection.execute('SELECT key_ref,revision,nonce,ciphertext FROM imortal_private.records WHERE tenant_ref=%s AND record_ref=%s',(scope.tenant_ref,scope.record_ref)).fetchone()
            if row is None:raise ValueError()
            envelope={'format':1,'tenant_ref':scope.tenant_ref,'record_ref':scope.record_ref,'key_ref':str(row[0]),'revision':row[1],'nonce':base64.b64encode(bytes(row[2])).decode(),'ciphertext':base64.b64encode(bytes(row[3])).decode()}
        except Exception:raise CustodyDenied('DATABASE_READ_UNAVAILABLE') from None
        return self.codec.open(scope,envelope)
