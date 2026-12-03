"""I_Mortal host composition mTLS fixtures; no production key enrollment."""
import dataclasses,hashlib,json,os,socket,ssl,stat,struct,threading,time,unittest
import test_provider_tls as fixtures
from provider_authority import AdmissionTlsAcceptedSocket,AdmissionTlsCapsuleReceiver,AdmissionDenied

class CapsuleReceiverTests(unittest.TestCase):
    setUpClass=classmethod(fixtures.TlsTests.setUpClass.__func__)
    tearDownClass=classmethod(fixtures.TlsTests.tearDownClass.__func__)
    setUp=fixtures.TlsTests.setUp
    current=fixtures.TlsTests.current
    clock=fixtures.TlsTests.clock
    make=fixtures.TlsTests.make
    def run_case(self,mode):
        family=socket.AF_INET6 if mode=='ipv6' else socket.AF_INET
        listener=socket.socket(family,socket.SOCK_STREAM);listener.bind(('::1' if family==socket.AF_INET6 else '127.0.0.1',0));listener.listen(1)
        client=socket.socket(family,socket.SOCK_STREAM);client.settimeout(2);client.connect(listener.getsockname())
        raw,_=listener.accept();raw.setblocking(False);metadata=os.fstat(raw.fileno());local,peer=raw.getsockname(),raw.getpeername()
        read,write=os.pipe();child=os.fork()
        if child==0:
            os.close(read);client.close();os.dup2(raw.fileno(),3,inheritable=False);raw.close();listener.close()
            receiver=None;alias=None;result=False;error=None;capsule_calls=0;handoff_calls=0;stop=threading.Event();other=None
            try:
                if mode=='unknown-peer':self.authority=dataclasses.replace(self.authority,enrolled_clients=frozenset((b'x'*32,)))
                handler=AdmissionTlsAcceptedSocket(authority=self.authority,context=self.server,verify_peer=self.current,monotonic=self.clock if mode=='fake-clock' else time.monotonic,timeout_ms=250)
                start=time.monotonic_ns();end=start+250000000;namespace=os.stat('/proc/self/ns/time')
                packet=bytearray(192);packet[:8]=b'IMAH0001'
                struct.pack_into('>QQIIIII',packet,8,metadata.st_dev,metadata.st_ino,metadata.st_uid,metadata.st_gid,int(family),local[1],peer[1])
                packet[48:48+(4 if family==socket.AF_INET else 16)]=socket.inet_pton(family,local[0]);packet[64:64+(4 if family==socket.AF_INET else 16)]=socket.inet_pton(family,peer[0]);packet[80:112]=b's'*32
                struct.pack_into('>QQI',packet,112,start,end,os.getpid());struct.pack_into('>QQ',packet,136,namespace.st_dev,namespace.st_ino)
                if mode=='wrong-inode':struct.pack_into('>Q',packet,16,metadata.st_ino+1)
                if mode=='reserved':packet[191]=1
                packet=bytes(packet)
                def capsule_current(value):
                    nonlocal capsule_calls,alias,other
                    capsule_calls+=1
                    if type(value) is not bytes or value!=packet:raise AssertionError('fixture immutable packet')
                    if mode=='capsule-deny' and capsule_calls==1 or mode=='capsule-deny-after' and capsule_calls==3:return False
                    if mode=='capsule-exception':raise RuntimeError('SENSITIVE_TEST_SENTINEL')
                    if mode=='expire':time.sleep(.30)
                    if mode=='mutate-enrollment':receiver.expected_scope=b't'*32
                    if mode=='alias-after' and capsule_calls==2:alias=os.dup(3)
                    if mode=='thread-after' and capsule_calls==1:
                        other=threading.Thread(target=lambda:stop.wait(2),daemon=True);other.start()
                    return True
                def handoff_current(proof):
                    nonlocal handoff_calls
                    handoff_calls+=1
                    if mode=='handoff-deny' and handoff_calls==1:return False
                    if mode=='handoff-deny-after' and handoff_calls==2:return False
                    if mode=='proof-copy':object.__setattr__(proof,'inode',proof.inode+1)
                    return True
                args=dict(handler=handler,expected_sha256=hashlib.sha256(packet).digest(),expected_scope=b's'*32,receiver_pid=os.getpid(),time_namespace_device=namespace.st_dev,time_namespace_inode=namespace.st_ino,verify_capsule=capsule_current,verify_handoff=handoff_current)
                if mode=='wrong-hash':args['expected_sha256']=b'x'*32
                if mode=='wrong-namespace':args['time_namespace_inode']+=1
                if mode=='missing-port':args['verify_capsule']=None
                if mode=='blocking':os.set_blocking(3,True)
                receiver=AdmissionTlsCapsuleReceiver(**args);result=receiver.serve_capsule(packet)
            except Exception as exc:error=type(exc).__name__+':'+str(exc)
            finally:
                stop.set()
                if other is not None:other.join(2)
            def identity():
                try:s=os.fstat(3);return (s.st_dev,s.st_ino,s.st_mode)
                except OSError:return None
            before=identity();calls=(capsule_calls,handoff_calls);retry_denied=True
            if receiver is not None:
                try:receiver.serve_capsule(packet);retry_denied=False
                except AdmissionDenied:pass
            report=dict(result=result,error=error,capsule_calls=capsule_calls,handoff_calls=handoff_calls,signs=self.f.signs,original_open=before is not None,retry_denied=retry_denied,retry_untouched=identity()==before and calls==(capsule_calls,handoff_calls))
            os.write(write,json.dumps(report).encode());os.close(write);os._exit(0)
        os.close(write);raw.close();listener.close();response=b''
        try:
            with self.client.wrap_socket(client,server_hostname='authority.test') as secure:
                secure.sendall(struct.pack('>I',188)+self.f.packet)
                while len(response)<100:
                    part=secure.recv(100-len(response))
                    if not part:break
                    response+=part
        except (OSError,ssl.SSLError):pass
        finally:client.close()
        payload=b''
        while True:
            part=os.read(read,4096)
            if not part:break
            payload+=part;self.assertLess(len(payload),8192)
        os.close(read);_,status=os.waitpid(child,0);self.assertEqual(status,0)
        report=json.loads(payload);self.assertNotIn('SENSITIVE',str(report));self.assertTrue(report['retry_denied']);self.assertTrue(report['retry_untouched'])
        return response,report
    def denied(self,mode,original_open=True):
        response,r=self.run_case(mode);self.assertEqual(response,b'');self.assertFalse(r['result']);self.assertEqual(r['signs'],0);self.assertEqual(r['original_open'],original_open);self.assertIn('AdmissionDenied:',r['error']);return r
    def test_ipv4_real_mtls(self):
        response,r=self.run_case('valid');self.assertEqual(len(response),100);self.assertTrue(r['result']);self.assertEqual((r['capsule_calls'],r['handoff_calls'],r['signs']),(3,2,1));self.assertFalse(r['original_open'])
    def test_ipv6_real_mtls(self):
        response,r=self.run_case('ipv6');self.assertEqual(len(response),100);self.assertTrue(r['result'])
    def test_wrong_hash_denied(self):self.denied('wrong-hash')
    def test_wrong_native_inode_denied(self):self.denied('wrong-inode')
    def test_reserved_bytes_denied(self):self.denied('reserved')
    def test_namespace_mismatch_denied(self):self.denied('wrong-namespace')
    def test_injected_clock_denied(self):self.denied('fake-clock')
    def test_missing_currentness_denied(self):self.denied('missing-port')
    def test_capsule_revoked_before_adoption(self):self.denied('capsule-deny')
    def test_capsule_revoked_after_adoption(self):self.denied('capsule-deny-after',False)
    def test_handoff_revoked_before_adoption(self):self.denied('handoff-deny')
    def test_handoff_revoked_after_adoption(self):self.denied('handoff-deny-after',False)
    def test_callback_error_redacted(self):self.denied('capsule-exception')
    def test_callback_expiry_preserves_original(self):self.denied('expire')
    def test_enrollment_mutation_denied(self):self.denied('mutate-enrollment')
    def test_late_alias_denied(self):self.denied('alias-after')
    def test_late_thread_denied(self):self.denied('thread-after')
    def test_unenrolled_tls_peer_denied(self):self.denied('unknown-peer',False)
    def test_blocking_socket_denied(self):self.denied('blocking')
    def test_handoff_proof_mutation_is_isolated(self):
        response,r=self.run_case('proof-copy');self.assertEqual(len(response),100);self.assertTrue(r['result'])

if __name__=='__main__':unittest.main()
