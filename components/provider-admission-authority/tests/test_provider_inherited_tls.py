"""I_Mortal isolated fixed-FD receiver fixtures; never production key custody."""
import dataclasses,json,os,socket,ssl,stat,struct,threading,unittest
import test_provider_tls as fixtures
from provider_authority import AdmissionSocketHandoff,AdmissionTlsAcceptedSocket,AdmissionTlsInheritedSocket,AdmissionDenied

class InheritedTests(unittest.TestCase):
    setUpClass=classmethod(fixtures.TlsTests.setUpClass.__func__)
    tearDownClass=classmethod(fixtures.TlsTests.tearDownClass.__func__)
    setUp=fixtures.TlsTests.setUp
    current=fixtures.TlsTests.current
    clock=fixtures.TlsTests.clock
    def make(self,**changes):
        args=dict(authority=self.authority,context=self.server,verify_peer=self.current,monotonic=self.clock,timeout_ms=250);args.update(changes)
        return AdmissionTlsAcceptedSocket(**args)

    def run_case(self,mode):
        family=socket.AF_INET6 if mode=='ipv6' else socket.AF_INET
        listener=socket.socket(family,socket.SOCK_STREAM);listener.bind(('::1' if family==socket.AF_INET6 else '127.0.0.1',0));listener.listen(1)
        client=socket.socket(family,socket.SOCK_STREAM);client.settimeout(2);client.connect(listener.getsockname())
        raw,_=listener.accept();raw.setblocking(False);metadata=os.fstat(raw.fileno())
        local,peer=raw.getsockname(),raw.getpeername()
        pin=AdmissionSocketHandoff(metadata.st_dev,metadata.st_ino,metadata.st_uid,metadata.st_gid,int(family),socket.inet_pton(family,local[0]),local[1],socket.inet_pton(family,peer[0]),peer[1],b's'*32,20.2)
        read,write=os.pipe();child=os.fork()
        if child==0:
            os.close(read);client.close();source=listener.fileno() if mode=='listener' else raw.fileno()
            if mode=='listener':pin=dataclasses.replace(pin,inode=os.fstat(source).st_ino)
            os.dup2(source,3,inheritable=True);raw.close();listener.close()
            calls=0;alias=None;receiver=None;result=False;error=None;stop=threading.Event();other=None
            try:
                if mode=='wrong-inode':pin=dataclasses.replace(pin,inode=pin.inode+1)
                if mode=='wrong-owner':pin=dataclasses.replace(pin,uid=pin.uid+1)
                if mode=='wrong-peer':pin=dataclasses.replace(pin,peer_address=b'\x7f\x00\x00\x02')
                if mode=='wrong-port':pin=dataclasses.replace(pin,local_port=pin.local_port-1)
                if mode=='zero-scope':pin=dataclasses.replace(pin,scope=bytes(32))
                if mode=='invalid-deadline':pin=dataclasses.replace(pin,deadline=True)
                if mode=='expired':pin=dataclasses.replace(pin,deadline=19.0)
                if mode=='blocking':os.set_blocking(3,True)
                if mode=='alias':alias=os.dup(3)
                if mode=='handler-used':self.handler.used=True
                if mode=='unknown-tls-peer':
                    self.authority=dataclasses.replace(self.authority,enrolled_clients=frozenset((b'x'*32,)));self.handler=self.make()
                def verify(value):
                    nonlocal calls,alias
                    calls+=1
                    if value.scope!=b's'*32:raise AssertionError('wrong copied public scope')
                    if mode=='deny-before' and calls==1 or mode=='deny-after' and calls==2:return False
                    if mode=='exception':raise RuntimeError('SENSITIVE_TEST_SENTINEL')
                    if mode=='mutate-copy':object.__setattr__(value,'inode',value.inode+1)
                    if mode=='mutate-original':object.__setattr__(pin,'inode',pin.inode+1)
                    if mode=='clock-expiry':self.tick=21.
                    if mode=='clock-rewind':self.tick=19.
                    if mode=='callback-alias':alias=os.dup(3)
                    if mode=='replace-original' and calls==1:
                        os.close(3)
                        if os.open('/dev/null',os.O_RDONLY)!=3:raise AssertionError('fixture replacement')
                    if mode=='post-transfer-alias' and calls==2:
                        for name in os.listdir('/proc/self/fd'):
                            try:metadata=os.fstat(int(name))
                            except OSError:continue
                            if (metadata.st_dev,metadata.st_ino)==(pin.device,pin.inode):alias=os.dup(int(name));break
                    return True
                receiver=AdmissionTlsInheritedSocket(handler=self.handler,pin=pin,verify_handoff=None if mode=='missing-port' else verify)
                if mode=='late-thread':
                    other=threading.Thread(target=lambda:stop.wait(2),daemon=True);other.start()
                result=receiver.serve_inherited()
                if mode=='valid-reuse-foreign' and os.open('/dev/null',os.O_RDONLY)!=3:raise AssertionError('fixture foreign handle')
            except Exception as exc:error=type(exc).__name__+':'+str(exc)
            finally:
                stop.set()
                if other is not None:other.join(2)
            def identity():
                try:
                    st=os.fstat(3);return (st.st_dev,st.st_ino,st.st_mode)
                except OSError:return None
            original=identity();original_open=original is not None
            alias_open=False
            if alias is not None:
                try:os.fstat(alias);alias_open=True
                except OSError:pass
            retries_denied=True
            if receiver is not None:
                before=calls
                try:receiver.serve_inherited();retries_denied=False
                except AdmissionDenied:pass
                retries_denied=retries_denied and before==calls
            payload=json.dumps(dict(result=result,error=error,calls=calls,signs=self.f.signs,original_open=original_open,fd3_socket=original_open and stat.S_ISSOCK(original[2]),alias_open=alias_open,retries_denied=retries_denied,retry_identity_preserved=identity()==original)).encode()
            os.write(write,payload);os.close(write);os._exit(0)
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
            payload+=part
            self.assertLess(len(payload),8192)
        os.close(read);_,status=os.waitpid(child,0);self.assertEqual(status,0)
        report=json.loads(payload);self.assertNotIn('SENSITIVE_TEST_SENTINEL',str(report));self.assertTrue(report['retries_denied']);self.assertTrue(report['retry_identity_preserved'])
        return response,report

    def denied(self,mode,original_open=True,calls=None):
        response,report=self.run_case(mode);self.assertEqual(response,b'');self.assertFalse(report['result']);self.assertEqual(report['signs'],0)
        self.assertIn('AdmissionDenied:',report['error']);self.assertEqual(report['original_open'],original_open)
        if calls is not None:self.assertEqual(report['calls'],calls)
        return report
    def test_ipv4_ownership_transfer_and_real_mtls(self):
        response,r=self.run_case('valid');self.assertEqual(len(response),100);self.assertTrue(r['result']);self.assertEqual(r['signs'],1);self.assertEqual(r['calls'],2);self.assertFalse(r['original_open'])
    def test_ipv6_ownership_transfer_and_real_mtls(self):
        response,r=self.run_case('ipv6');self.assertEqual(len(response),100);self.assertTrue(r['result']);self.assertFalse(r['original_open'])
    def test_mismatched_inode_preserves_borrowed_descriptor(self):self.denied('wrong-inode',calls=0)
    def test_mismatched_peer_preserves_borrowed_descriptor(self):self.denied('wrong-peer',calls=0)
    def test_mismatched_local_port_denied(self):self.denied('wrong-port',calls=0)
    def test_scope_is_mandatory(self):self.denied('zero-scope',calls=0)
    def test_nonblocking_descriptor_required(self):self.denied('blocking',calls=0)
    def test_listener_is_not_a_connection(self):self.denied('listener',calls=0)
    def test_alias_is_rejected_and_preserved(self):self.assertTrue(self.denied('alias',calls=0)['alias_open'])
    def test_handoff_revocation_before_transfer(self):self.denied('deny-before',calls=1)
    def test_handoff_revocation_after_transfer(self):self.denied('deny-after',original_open=False,calls=2)
    def test_handoff_exception_is_redacted(self):self.denied('exception',calls=1)
    def test_mutating_proof_copy_does_not_change_enrollment(self):
        response,r=self.run_case('mutate-copy');self.assertEqual(len(response),100);self.assertTrue(r['result']);self.assertEqual(r['calls'],2)
    def test_mutating_original_pin_is_rejected(self):self.denied('mutate-original',calls=1)
    def test_expired_deadline_preserves_original(self):self.denied('expired',calls=0)
    def test_boolean_deadline_denied(self):self.denied('invalid-deadline',calls=0)
    def test_deadline_expiry_during_handoff_denies(self):self.denied('clock-expiry',calls=1)
    def test_clock_rewind_during_handoff_denies(self):self.denied('clock-rewind',calls=1)
    def test_missing_handoff_port_or_used_handler_denies(self):
        self.denied('missing-port',calls=0);self.denied('handler-used',calls=0)
    def test_callback_alias_and_unenrolled_tls_peer_denied(self):
        self.assertTrue(self.denied('callback-alias',calls=1)['alias_open']);self.denied('unknown-tls-peer',original_open=False,calls=2)
    def test_mismatched_owner_is_denied(self):self.denied('wrong-owner',calls=0)
    def test_alias_created_after_transfer_is_not_silently_closed(self):self.assertTrue(self.denied('post-transfer-alias',calls=2)['alias_open'])
    def test_callback_replaced_original_is_preserved(self):self.assertFalse(self.denied('replace-original',calls=1)['fd3_socket'])
    def test_reuse_does_not_touch_unrelated_reused_fd3(self):
        response,r=self.run_case('valid-reuse-foreign');self.assertEqual(len(response),100);self.assertTrue(r['result']);self.assertFalse(r['fd3_socket']);self.assertEqual(r['signs'],1)
    def test_thread_created_after_enrollment_denies_before_adoption(self):self.denied('late-thread',calls=0)

if __name__=='__main__':unittest.main()
