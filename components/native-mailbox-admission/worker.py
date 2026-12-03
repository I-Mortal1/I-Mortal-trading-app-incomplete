"""I_Mortal native mailbox journal-worker candidate, never a bootstrap."""
from imortal_custody.common import CustodyDenied
from imortal_custody.mailbox_worker import ProtectedMailboxWorkerJournals,ROLES
from .factory import ProtectedNativeMailboxFactory


class ProtectedNativeMailboxWorkerJournals(ProtectedMailboxWorkerJournals):
    # Inherit existing-only, private-file, anchored journal open/close checks.
    # The SSL request context manager must not be used for native IPC.
    def request(self,**_):raise CustodyDenied('NATIVE_MAILBOX_WORKER_STREAM_ONLY')

    def serve_stream(self,*,factory,channel,remaining):
        owned=False
        try:
            self._profile()
            if self._request_used or type(factory) is not ProtectedNativeMailboxFactory:raise ValueError()
            journals=self.journals
            actual=factory._journals()
            if (factory._thread!=self._thread or type(actual) is not tuple or len(actual)!=len(ROLES)
                    or any(actual[i] is not journals[role] for i,role in enumerate(ROLES))):raise ValueError()
            factory._profile()
            self._request_used=True;self._factory=factory;owned=True
            return ProtectedNativeMailboxFactory.serve_stream(factory,channel=channel,remaining=remaining)
        except Exception:raise CustodyDenied('NATIVE_MAILBOX_WORKER_DENIED_OR_UNCERTAIN') from None
        finally:
            if owned:
                self._owner();self._factory=None
                try:ProtectedNativeMailboxFactory.close(factory)
                except Exception:raise CustodyDenied('NATIVE_MAILBOX_WORKER_CLEANUP_UNCERTAIN') from None
