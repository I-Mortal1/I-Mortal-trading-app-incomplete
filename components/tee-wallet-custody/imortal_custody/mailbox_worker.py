"""Existing, independently anchored worker journals; never a trust bootstrap.

Approved private paths/streams/anchors come from the measured host, never client
frames. No journal creation/reset, approving anchor, key loading or activation.
The owning worker closes its factory before closing all journal connections.
"""
from contextlib import contextmanager
from pathlib import Path
from types import MappingProxyType
import os
import stat
import threading
from .common import CustodyDenied, hex_digest
from .journal import AuthorizationJournal
from .mailbox_factory import ProtectedMailboxRequestFactory

ROLES = ('plans','root','data','registry','admission','quota')


class ProtectedMailboxWorkerJournals:
    def __init__(self, *, paths, streams, anchors):
        try:
            if os.name != 'posix' or any(type(v) is not dict or set(v) != set(ROLES) for v in (paths,streams,anchors)):
                raise ValueError()
            self._paths = {role:Path(paths[role]) for role in ROLES}
            self._streams = {role:hex_digest(streams[role]) for role in ROLES}
            self._anchors = dict(anchors)
            if len(set(self._paths.values())) != 6 or len(set(self._streams.values())) != 6:raise ValueError()
            self._thread = threading.get_ident();self._attempted = self._closed = False
            self._journals = {};self._factory = None;self._request_used = False
            self._files = self._files_current()
            self._pins = tuple((role,self._paths[role],self._streams[role],self._anchors[role],
                self._anchors[role].read,self._anchors[role].compare_and_swap) for role in ROLES)
            self._profile()
        except Exception:raise CustodyDenied('EXISTING_PROTECTED_MAIL_WORKER_JOURNALS_REQUIRED') from None

    def _files_current(self):
        identities = {}
        for role,path in self._paths.items():
            if (not path.is_absolute() or path.resolve() != path
                    or any(parent.is_symlink() for parent in path.parents)):raise ValueError()
            parent = path.parent.stat();info = path.lstat()
            if (parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o077
                    or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):raise ValueError()
            identities[role] = (info.st_dev,info.st_ino)
        if len(set(identities.values())) != 6:raise ValueError()
        return identities

    def _profile(self):
        if self._closed or threading.get_ident() != self._thread or self._files_current() != self._files:raise ValueError()
        for role,path,stream,anchor,read,cas in self._pins:
            if (self._paths[role] != path or self._streams[role] != stream or self._anchors[role] is not anchor
                    or not callable(read) or not callable(cas)
                    or (anchor.read,anchor.compare_and_swap) != (read,cas)):raise ValueError()

    def __enter__(self):
        owned = False
        try:
            self._profile()
            if self._attempted:raise ValueError()
            self._attempted = True
            owned = True
            for role in ROLES:
                self._profile()
                self._journals[role] = AuthorizationJournal(self._paths[role],stream=self._streams[role],
                    anchor=self._anchors[role],bootstrap=False)
                self._profile()
            return self
        except BaseException as error:
            # Do not close another worker's state on an invalid foreign call.
            if owned and threading.get_ident() == self._thread and not self._closed:self.close()
            if not isinstance(error,Exception):raise
            raise CustodyDenied('MAIL_WORKER_JOURNAL_OPEN_DENIED_OR_UNCERTAIN') from None

    @property
    def journals(self):
        try:
            self._profile()
            if set(self._journals) != set(ROLES):raise ValueError()
            for role,journal in self._journals.items():
                if (type(journal) is not AuthorizationJournal or journal.db is None
                        or journal.path != self._paths[role] or journal.stream != self._streams[role]
                        or journal.anchor is not self._anchors[role]):raise ValueError()
                journal._current()  # Independently anchored state, not a metadata pass flag.
                self._profile()
            return MappingProxyType(dict(self._journals))
        except Exception:raise CustodyDenied('CURRENT_MAIL_WORKER_JOURNALS_REQUIRED') from None

    @contextmanager
    def request(self, *, factory, connection, peer_certificate_sha256, binding):
        owned = False
        try:
            self._profile()
            if self._request_used or type(factory) is not ProtectedMailboxRequestFactory:raise ValueError()
            journals = self.journals
            if (factory._thread != self._thread
                    or any(a is not b for a,b in zip(factory._journals(),(journals[k] for k in ROLES)))):raise ValueError()
            factory._profile()
            self._request_used = True;self._factory = factory;owned = True
            with factory(connection=connection,peer_certificate_sha256=peer_certificate_sha256,binding=binding) as request:
                yield request
        except Exception:raise CustodyDenied('MAIL_WORKER_REQUEST_DENIED_OR_UNCERTAIN') from None
        finally:
            if owned:
                self._owner()
                factory.close();self._factory = None

    def _owner(self):
        if threading.get_ident() != self._thread:raise CustodyDenied('MAIL_WORKER_OWNER_THREAD_REQUIRED')

    def close(self):
        self._owner()
        if self._closed:return
        self._closed = True;failed = False;interrupted = None
        factory,self._factory = self._factory,None
        journals,self._journals = self._journals,{}
        try:
            if factory is not None:factory.close()
        except BaseException as error:
            failed = True
            if not isinstance(error,Exception):interrupted = error
        for role in reversed(ROLES):
            journal = journals.get(role)
            if journal is not None:
                try:journal.close()
                except BaseException as error:
                    failed = True
                    if not isinstance(error,Exception) and interrupted is None:interrupted = error
        if interrupted is not None:raise interrupted
        if failed:raise CustodyDenied('MAIL_WORKER_RESOURCE_CLEANUP_UNCERTAIN') from None

    def __exit__(self,*_):self.close()
