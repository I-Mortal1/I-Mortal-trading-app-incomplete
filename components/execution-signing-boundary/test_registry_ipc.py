"""Actual inherited-style kernel socket fixtures, no production authority."""
import os
import array
import socket
import struct
import threading
import unittest
from unittest.mock import patch
from imortal_custody.common import CustodyDenied
from registry_ipc import RegistryIPCExchange

class RegistryIPCTests(unittest.TestCase):
 def setUp(self):
  self.server,self.client=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
  for sock in (self.server,self.client):sock.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);sock.settimeout(1);self.addCleanup(sock.close)
  self.config=dict(channel=self.client,peer_pid=os.getpid(),peer_uid=os.geteuid(),creator_pid=os.getpid(),creator_uid=os.geteuid())
  self.exchange=RegistryIPCExchange(**self.config);self.addCleanup(self.exchange.close);self.failures=[]
 def server_reply(self,mode='valid'):
  def work():
   try:
    data=self.server.recv(4125);packet=b'IMRKR001'+data[8:24]+struct.pack('!I',2)+b'{}'
    if mode=='magic':packet=b'WRONG001'+packet[8:]
    if mode=='nonce':packet=packet[:8]+b'z'*16+packet[24:]
    if mode=='length':packet=packet[:24]+struct.pack('!I',3)+packet[28:]
    if mode=='empty':packet=packet[:24]+bytes(4)
    if mode=='oversize':packet=packet[:24]+struct.pack('!I',16385)+b'x'*16385
    if mode=='eof':self.server.close();return
    if mode=='rights':
     fd=os.memfd_create('public-ipc-fixture',os.MFD_CLOEXEC)
     try:self.server.sendmsg([packet],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,struct.pack('i',fd))])
     finally:os.close(fd)
    else:self.server.sendmsg([packet])
   except Exception as e:self.failures.append(type(e).__name__)
  thread=threading.Thread(target=work);thread.start();self.addCleanup(thread.join,2);return thread
 def test_valid_public_bytes(self):
  thread=self.server_reply();self.assertEqual(self.exchange(b'{}'),b'{}');thread.join(2);self.assertFalse(self.failures)
 def test_malformed_or_descriptor_reply_retires_channel(self):
  for mode in ('magic','nonce','length','empty','oversize','eof','rights'):
   with self.subTest(mode=mode):
    self.setUp();thread=self.server_reply(mode)
    with self.assertRaisesRegex(CustodyDenied,'^REGISTRY_IPC_DENIED_OR_UNCERTAIN$'):self.exchange(b'{}')
    thread.join(2);self.assertEqual(self.client.fileno(),-1)
    with self.assertRaises(CustodyDenied):self.exchange(b'{}')
 def test_wrong_creator_rejected_before_traffic(self):
  self.config['creator_pid']+=1
  with self.assertRaisesRegex(CustodyDenied,'^REGISTRY_IPC_ENROLLMENT_REQUIRED$'):RegistryIPCExchange(**self.config)
 def test_wrong_actor_rejected_on_reply(self):
  self.exchange.close();self.setUp();self.config['peer_pid']+=1;exchange=RegistryIPCExchange(**self.config);self.server_reply()
  with self.assertRaises(CustodyDenied):exchange(b'{}')
 def test_missing_passcred_rejected(self):
  self.client.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,0)
  with self.assertRaises(CustodyDenied):self.exchange(b'{}')
 def test_inheritable_socket_rejected(self):
  self.client.set_inheritable(True)
  with self.assertRaises(CustodyDenied):self.exchange(b'{}')
 def test_invalid_request_retires_without_sending(self):
  for wire in (b'',b'x'*4097,'not-bytes'):
   with self.subTest(wire_type=type(wire).__name__):
    self.setUp()
    with self.assertRaises(CustodyDenied):self.exchange(wire)
    self.assertEqual(self.client.fileno(),-1)
 def test_clock_budget_rejected_before_waiting(self):
  with patch('registry_ipc.time.monotonic',side_effect=[1.0,7.0]):
   with self.assertRaises(CustodyDenied):self.exchange(b'{}')
 def test_invalid_initial_clock_retires_before_traffic(self):
  for value in (-1.0,float('nan'),float('inf'),True):
   with self.subTest(kind=repr(value)):
    self.setUp()
    with patch('registry_ipc.time.monotonic',return_value=value):
     with self.assertRaises(CustodyDenied):self.exchange(b'{}')
    self.assertEqual(self.client.fileno(),-1)
    self.assertEqual(self.server.recv(4125),b'')
 def test_clock_rollback_after_received_response_retires(self):
  thread=self.server_reply()
  with patch('registry_ipc.time.monotonic',side_effect=[1.0,2.0,3.0,2.5]):
   with self.assertRaises(CustodyDenied):self.exchange(b'{}')
  thread.join(2);self.assertFalse(thread.is_alive());self.assertFalse(self.failures)
  self.assertEqual(self.client.fileno(),-1)
  with self.assertRaises(CustodyDenied):self.exchange(b'{}')
 def test_stream_socket_not_accepted(self):
  left,right=socket.socketpair();self.addCleanup(left.close);self.addCleanup(right.close);left.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);self.config['channel']=left
  with self.assertRaises(CustodyDenied):RegistryIPCExchange(**self.config)
 def test_overlapping_call_denied_without_second_packet(self):
  entered=threading.Event();release=threading.Event()
  def server():
   data=self.server.recv(4125);entered.set();release.wait(1);self.server.sendmsg([b'IMRKR001'+data[8:24]+struct.pack('!I',2)+b'{}'])
  server_thread=threading.Thread(target=server);server_thread.start();results=[]
  caller=threading.Thread(target=lambda:results.append(self.exchange(b'{}')));caller.start();self.assertTrue(entered.wait(1))
  try:
   with self.assertRaises(CustodyDenied):self.exchange(b'{}')
  finally:release.set();caller.join(2);server_thread.join(2)
  self.assertEqual(results,[b'{}'])

 def test_unexpected_descriptor_is_closed_not_leaked(self):
  before=len(os.listdir('/proc/self/fd'));thread=self.server_reply('rights')
  with self.assertRaises(CustodyDenied):self.exchange(b'{}')
  thread.join(2);self.assertEqual(len(os.listdir('/proc/self/fd')),before-1)

 def _injected_handles_are_closed(self, count=1, socket_handle=False, empty=False):
  before=len(os.listdir('/proc/self/fd'));sources=[];other=None
  if socket_handle:
   source,other=socket.socketpair();sources=[source.fileno()]
  else:
   source=None
   sources=[os.memfd_create('I_Mortal-public-handle-fixture',os.MFD_CLOEXEC) for _ in range(count)]
  failures=[]
  def reply():
   try:
    data=self.server.recv(4125)
    packet=b'' if empty else b'IMRKR001'+data[8:24]+struct.pack('!I',2)+b'{}'
    self.server.sendmsg([packet],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',sources))])
   except Exception as error:failures.append(type(error).__name__)
   finally:
    if source is not None:source.close();other.close()
    else:
     for fd in sources:os.close(fd)
  thread=threading.Thread(target=reply);thread.start()
  try:
   with self.assertRaisesRegex(CustodyDenied,'^REGISTRY_IPC_DENIED_OR_UNCERTAIN$'):self.exchange(b'{}')
  finally:thread.join(2)
  self.assertFalse(thread.is_alive());self.assertFalse(failures)
  self.assertEqual(self.client.fileno(),-1)
  self.assertEqual(len(os.listdir('/proc/self/fd')),before-1)
  with self.assertRaises(CustodyDenied):self.exchange(b'{}')

 def test_injected_socket_closed_and_channel_retired(self):
  self._injected_handles_are_closed(socket_handle=True)

 def test_oversized_handle_batch_closed_and_channel_retired(self):
  self._injected_handles_are_closed(count=80)

 def test_empty_reply_with_handle_closed_and_channel_retired(self):
  self._injected_handles_are_closed(empty=True)

 def test_kernel_control_truncation_positive_control(self):
  before=len(os.listdir('/proc/self/fd'));received=[]
  sources=[os.memfd_create('I_Mortal-public-truncation-control',os.MFD_CLOEXEC) for _ in range(80)]
  try:
   self.server.sendmsg([b'Q'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',sources))])
   data,control,flags,_=self.client.recvmsg(1,256,socket.MSG_CMSG_CLOEXEC)
   for level,kind,value in control:
    if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS:
     handles=array.array('i');handles.frombytes(value[:len(value)//handles.itemsize*handles.itemsize]);received.extend(handles)
   self.assertEqual(data,b'Q');self.assertTrue(flags&socket.MSG_CTRUNC)
   self.assertGreater(len(received),0);self.assertLess(len(received),80)
  finally:
   for fd in received+sources:os.close(fd)
  self.assertEqual(len(os.listdir('/proc/self/fd')),before)
 def test_channel_exchange_limit_retires_before_extra_send(self):
  seen=[]
  def server():
   for _ in range(512):
    data=self.server.recv(4125);seen.append(1)
    self.server.sendmsg([b'IMRKR001'+data[8:24]+struct.pack('!I',2)+b'{}'])
  thread=threading.Thread(target=server);thread.start()
  for _ in range(512):self.assertEqual(self.exchange(b'{}'),b'{}')
  with self.assertRaises(CustodyDenied):self.exchange(b'{}')
  thread.join(2);self.assertEqual(len(seen),512);self.assertEqual(self.client.fileno(),-1)

 def test_replaced_same_creator_socket_denied_before_traffic(self):
  left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
  self.addCleanup(left.close);self.addCleanup(right.close)
  for sock in (left,right):sock.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
  original=os.fstat(self.client.fileno());replacement=os.fstat(right.fileno())
  self.assertNotEqual((original.st_dev,original.st_ino),(replacement.st_dev,replacement.st_ino))
  # Both pairs have identical creator PID/UID and socket options. Only the
  # independently held instance pin distinguishes this replacement.
  self.assertEqual(self.client.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12),right.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
  os.dup2(right.fileno(),self.client.fileno(),inheritable=False)
  with self.assertRaises(CustodyDenied):self.exchange(b'{}')
  self.assertEqual(self.client.fileno(),-1)
  left.setblocking(False)
  with self.assertRaises(BlockingIOError):left.recv(4125)

if __name__=='__main__':unittest.main()
