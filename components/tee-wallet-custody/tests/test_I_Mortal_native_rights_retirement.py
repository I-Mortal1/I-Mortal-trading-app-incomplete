"""I_Mortal rejected ancillary rights cleanup, with mocked public descriptors."""
import array,socket,threading,unittest
from types import SimpleNamespace
from unittest.mock import patch
from imortal_custody.common import CustodyDenied
import imortal_custody.native_tls_handoff as module

class Tests(unittest.TestCase):
    def exercise(self,groups,failed):
        channel=object.__new__(module.NativeTlsHandoff)
        channel._sequence=1;channel._lock=threading.Lock();channel._grant=b'p'*32
        channel._closed=False
        ancillary=[(socket.SOL_SOCKET,getattr(socket,'SCM_RIGHTS',1),array.array('i',group).tobytes()) for group in groups]
        def receive(buffers,*args):return 52,ancillary,0,None
        channel._socket=SimpleNamespace(settimeout=lambda _:None,sendmsg=lambda parts:sum(map(len,parts)),recvmsg_into=receive)
        seen=[]
        def close(fd):
            seen.append(fd)
            if fd in failed:raise OSError('public injected close error')
        def retire(value):value._closed=True
        with patch.object(socket,'MSG_CMSG_CLOEXEC',getattr(socket,'MSG_CMSG_CLOEXEC',0x40000000),create=True),patch.object(socket,'SCM_RIGHTS',getattr(socket,'SCM_RIGHTS',1),create=True),patch.object(module.NativeTlsHandoff,'_current',return_value=1),patch.object(module.NativeTlsHandoff,'_retire',retire),patch.object(module.os,'close',side_effect=close):
            with self.assertRaises(CustodyDenied) as caught:channel._exchange(1,b'',0)
            self.assertEqual(str(caught.exception),'NATIVE_TLS_HANDOFF_DENIED_OR_UNCERTAIN')
        self.assertTrue(channel._closed);self.assertEqual(channel._sequence,1)
        self.assertFalse(channel._lock.locked())
        return seen
    def test_all_received_descriptors_attempted(self):self.assertEqual(self.exercise([[101,102]],set()),[101,102])
    def test_first_close_error_does_not_skip_later_descriptors(self):self.assertEqual(self.exercise([[101,102,103]],{101}),[101,102,103])
    def test_middle_close_error_does_not_skip_tail(self):self.assertEqual(self.exercise([[101,102,103]],{102}),[101,102,103])
    def test_multiple_messages_survive_close_error(self):self.assertEqual(self.exercise([[101,102],[103,104]],{101,103}),[101,102,103,104])
    def test_every_close_can_fail_without_accepting_message(self):self.assertEqual(self.exercise([[101,102]],{101,102}),[101,102])

if __name__=='__main__':unittest.main()
