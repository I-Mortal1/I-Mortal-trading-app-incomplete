"""Current signed immutable runtime authority for the EVM proof worker.

Uses existing exact registration SNP/vTPM/channel/root verification. Does not
issue releases, enroll bootstraps, approve consensus or accept inventory as proof.
"""
import os
from copy import deepcopy
from pathlib import Path,PurePosixPath
from .common import CustodyDenied,digest,hex_digest,strict_json
from .registration_public import public_registration_evidence
from .registration_tee import RegistrationTeeAuthority
from .release_manifest import SignedReleaseVerifier
from . import evm_worker_transport,evm_deployment,registration_tee,release_manifest


class SignedV3WorkerRuntimeAuthority:
    def __init__(self, *, authority, release_verifier, release_root, release_wire,
                 worker_identity, node_path, release_path, configuration_path):
        try:
            if type(authority) is not RegistrationTeeAuthority or type(release_verifier) is not SignedReleaseVerifier:raise ValueError()
            root=Path(release_root);node=Path(node_path);release=Path(release_path);configuration=Path(configuration_path)
            for p in (root,node,release,configuration):
                if not p.is_absolute() or p.resolve()!=p:raise ValueError()
            identity=deepcopy(worker_identity)
            if type(identity) is not dict or set(identity)!={'protocol','runtime_digest','node_sha256','script_sha256','release_sha256','configuration_digest'} or identity['protocol']!='imortal-v3-proof-runtime-v1':raise ValueError()
            for k in identity:
                if k!='protocol':hex_digest(identity[k])
            self.authority,self.releases=authority,release_verifier
            self.root,self.node,self.release,self.configuration=str(root),str(node),str(release),str(configuration)
            self._wire,self._identity=deepcopy(release_wire),identity
            self._objects=self._references();self._pins=self._profile()
        except Exception:raise CustodyDenied('SIGNED_V3_RUNTIME_COMPOSITION_REQUIRED') from None

    def _references(self):
        k=self.releases.key
        return (self.authority,self.releases,k,getattr(k,'key',None),self.releases.current,self.releases.clock)

    def _profile(self):
        k=self.releases.key
        return (self.root,self.node,self.release,self.configuration,digest(self._wire),digest(self._identity),
                tuple(getattr(k,n,None) for n in ('role','version','fingerprint')))

    def _pinned(self):
        if (any(a is not b for a,b in zip(self._references(),self._objects)) or self._profile()!=self._pins):raise ValueError()
        self.authority._assert_profile()

    def _root_current(self,authorize):
        self._pinned()
        if authorize() is not True:raise ValueError()
        operation=deepcopy(self.authority._operation)
        if type(operation) is not dict:raise ValueError()
        record=self.authority.journal.current(operation['request_id'])
        if not record:raise ValueError()
        if record['state']=='signing':self.authority.revalidate(operation)
        elif record['state']=='signed':self.authority.revalidate_completed(operation,result_digest=hex_digest(record['signature_digest']))
        else:raise ValueError()
        self._pinned()
        if authorize() is not True:raise ValueError()

    def _immutable_tree(self):
        root=Path(self.root);files=self._wire['payload']['files']
        if type(files) is not dict or not 1<=len(files)<=10000:raise ValueError()
        paths=[root]
        for name in files:
            if type(name) is not str or not name or '\\' in name:raise ValueError()
            p=PurePosixPath(name)
            if p.is_absolute() or str(p)!=name or any(part in ('.','..') for part in p.parts):raise ValueError()
            paths.append(root/name)
        for p in paths:
            if p.resolve()!=p or not os.statvfs(p).f_flag & os.ST_RDONLY:raise ValueError()

    def verify_current(self, *, runtime_root, identity, authorize):
        try:
            if runtime_root!=self.root or type(identity) is not dict or identity!=self._identity:raise ValueError()
            self._root_current(authorize)
            self._immutable_tree()
            verified=self.releases.verify(Path(self.root),deepcopy(self._wire))
            self._pinned()
            if (verified!={'release':self.authority._verifier.image,'version':self._wire['payload']['version'],
                          'manifest_digest':self._identity['runtime_digest']}):raise ValueError()
            files=self._wire['payload']['files'];root=Path(self.root)
            required=[Path(__file__),Path(evm_worker_transport.__file__),Path(evm_deployment.__file__),
                Path(registration_tee.__file__),Path(release_manifest.__file__),Path(self.node),Path(self.release),Path(self.configuration),
                root/'custody/deployment-worker-cli-v3.mjs',Path(self.authority._verifier.hardware.path)]
            for p in required:
                if p.resolve()!=p or not p.is_relative_to(root) or p.relative_to(root).as_posix() not in files:raise ValueError()
            with Path(self.configuration).open('rb') as source:raw=source.read(32769)
            if len(raw)>32768:raise ValueError()
            configuration=strict_json(raw);public_registration_evidence(configuration)
            if digest(configuration)!=self._identity['configuration_digest']:raise ValueError()
            expected={self.node:self._identity['node_sha256'],self.release:self._identity['release_sha256'],
                str(root/'custody/deployment-worker-cli-v3.mjs'):self._identity['script_sha256'],
                self.authority._verifier.hardware.path:self.authority._verifier.hardware.sha}
            for path,sha in expected.items():
                if files[Path(path).relative_to(root).as_posix()]!=sha:raise ValueError()
            # Reject writable nested mounts before AND after complete-tree hashing.
            self._immutable_tree()
            self._root_current(authorize)
            return True
        except Exception:raise CustodyDenied('SIGNED_V3_RUNTIME_DENIED') from None


def compose_signed_v3_worker(*, authority, release_verifier, release_root, release_wire,
                             node_path, release_path, configuration_path, timeout_seconds=30):
    """Derive pins from the operator-supplied signed manifest; never sign/enroll it.

    Approval is deferred to every worker currentness check, with the real root
    operation, SNP/channel verification and independently current release policy.
    """
    try:
        root=Path(release_root);files=release_wire['payload']['files']
        def pinned(path):
            p=Path(path)
            if p.resolve()!=p or not p.is_absolute() or not p.is_relative_to(root):raise ValueError()
            return hex_digest(files[p.relative_to(root).as_posix()])
        with Path(configuration_path).open('rb') as source:raw=source.read(32769)
        if len(raw)>32768:raise ValueError()
        configuration=strict_json(raw);public_registration_evidence(configuration)
        identity={'protocol':'imortal-v3-proof-runtime-v1','runtime_digest':digest(release_wire['payload']),
            'node_sha256':pinned(node_path),'script_sha256':pinned(root/'custody/deployment-worker-cli-v3.mjs'),
            'release_sha256':pinned(release_path),'configuration_digest':digest(configuration)}
        pinned(configuration_path)
        runtime=SignedV3WorkerRuntimeAuthority(authority=authority,release_verifier=release_verifier,
            release_root=str(root),release_wire=release_wire,worker_identity=identity,node_path=node_path,
            release_path=release_path,configuration_path=configuration_path)
        return evm_worker_transport.PinnedV3DeploymentWorker(runtime_root=str(root),runtime_digest=identity['runtime_digest'],
            node_path=node_path,node_sha256=identity['node_sha256'],script_sha256=identity['script_sha256'],
            release_path=release_path,release_sha256=identity['release_sha256'],configuration=configuration,
            runtime_authority=runtime,timeout_seconds=timeout_seconds)
    except Exception:raise CustodyDenied('SIGNED_V3_WORKER_COMPOSITION_DENIED') from None
