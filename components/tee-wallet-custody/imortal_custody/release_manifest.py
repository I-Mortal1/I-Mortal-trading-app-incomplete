"""Pinned public-key verification of a complete, signed release tree.

Offline signatures do not establish current revocation or prevent rollback.
An independent current-release authority must approve the exact version/digest.
No signing key, self-approval, release publishing, or production activation here.
"""
import hashlib
import os
import stat
from pathlib import Path,PurePosixPath
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json,snapshot_public_json
from .attestation import decode64

class SignedReleaseVerifier:
    def __init__(self,*,public_key=None,current_release,clock,signature_profile=None):
        from .I_Mortal_public_signature_profile import P256SignatureProfile
        if not callable(current_release) or not callable(clock):raise CustodyDenied('PINNED_RELEASE_PROVIDER_REQUIRED')
        if signature_profile is not None:
            if public_key is not None or type(signature_profile) is not P256SignatureProfile or signature_profile.role != "release":
                raise CustodyDenied("PINNED_RELEASE_SIGNATURE_PROFILE_REQUIRED")
            self.key=signature_profile
        else:
            self.key=Ed25519PublicKey.from_public_bytes(public_key)
        self.current=current_release;self.clock=clock
        self._objects=(self.key,getattr(self.key,'key',None),current_release,clock)
        self._methods=(self.key.verify,getattr(self.key,'message',None))
        self._key_profile=tuple(getattr(self.key,k,None) for k in ('role','version','fingerprint'))

    def _profile(self):
        if (any(a is not b for a,b in zip((self.key,getattr(self.key,'key',None),self.current,self.clock),self._objects))
                or (self.key.verify,getattr(self.key,'message',None))!=self._methods
                or tuple(getattr(self.key,k,None) for k in ('role','version','fingerprint'))!=self._key_profile):raise ValueError()

    @staticmethod
    def _metadata(info):
        return tuple(getattr(info,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns'))

    def _tree(self,directory,expected):
        # Protected backend needs no-follow opens; no weaker platform fallback.
        if not hasattr(os,'O_NOFOLLOW') or directory.resolve()!=directory:raise ValueError()
        paths=[directory];actual={};metadata={}
        for p in directory.rglob('*'):
            paths.append(p)
            if len(paths)>100000:raise ValueError()
        for p in paths:
            info=p.lstat();identity=self._metadata(info);metadata[p]=identity
            if stat.S_ISDIR(info.st_mode):continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or not 0<=info.st_size<=512*1024*1024:raise ValueError()
            name=p.relative_to(directory).as_posix()
            if name not in expected:raise ValueError()
            flags=os.O_RDONLY|os.O_NOFOLLOW|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_CLOEXEC',0)
            fd=os.open(p,flags)
            try:source=os.fdopen(fd,'rb',buffering=0)
            except BaseException:
                os.close(fd);raise
            with source:
                if self._metadata(os.fstat(source.fileno()))!=identity:raise ValueError()
                remaining=info.st_size;hasher=hashlib.sha256()
                while remaining:
                    chunk=source.read(min(remaining,1024*1024))
                    if not chunk:raise ValueError()
                    hasher.update(chunk);remaining-=len(chunk)
                if source.read(1) or self._metadata(os.fstat(source.fileno()))!=identity:raise ValueError()
            if self._metadata(p.lstat())!=identity:raise ValueError()
            actual[name]=hasher.hexdigest()
        if actual!=expected:raise ValueError()
        for p,identity in metadata.items():
            if self._metadata(p.lstat())!=identity:raise ValueError()
        return metadata

    def verify(self,root,wire):
        try:
            self._profile()
            wire=snapshot_public_json(wire)
            if type(wire) is not dict or set(wire)!={'payload','signature'} or type(wire['signature']) is not str or len(wire['signature'])!=86:raise ValueError()
            signature=wire['signature'];encoded=canonical(wire['payload'])
            if len(encoded)>2_000_000:raise ValueError()
            payload=strict_json(encoded)  # Detached exact bytes that the signature verifies.
            self.key.verify(decode64(signature),encoded);self._profile()
            if type(payload) is not dict or set(payload)!={'protocol','release','version','issued_at','expires_at','files'} or payload['protocol']!='imortal-release-v1':raise ValueError()
            hex_digest(payload['release'])
            now=self.clock()
            if any(type(x)is not int for x in (now,payload['version'],payload['issued_at'],payload['expires_at'])) or payload['version']<1 or not 0<=payload['issued_at']<=now<payload['expires_at']<2**63:raise ValueError()
            expected=payload['files']
            if not isinstance(expected,dict) or not 1<=len(expected)<=10000:raise ValueError()
            directory=Path(root)
            if not directory.is_absolute() or directory.resolve()!=directory or not directory.is_dir():raise ValueError()
            for name,h in expected.items():
                path=PurePosixPath(name)
                if not name or '\\' in name or path.is_absolute() or str(path)!=name or any(p in ('.','..') for p in path.parts):raise ValueError()
                hex_digest(h)
            before=self._tree(directory,expected)
            fingerprint=digest(payload)
            self._profile();checked=self.clock()
            if type(checked) is not int or not now<=checked<payload['expires_at']:raise ValueError()
            if self.current(payload['release'],payload['version'],fingerprint,checked)is not True:raise ValueError()
            self._profile()
            if self._tree(directory,expected)!=before:raise ValueError()
            finished=self.clock();self._profile()
            if type(finished) is not int or not checked<=finished<payload['expires_at']:raise ValueError()
            return {'release':payload['release'],'version':payload['version'],'manifest_digest':fingerprint}
        except Exception:raise CustodyDenied('SIGNED_CURRENT_RELEASE_REQUIRED') from None
