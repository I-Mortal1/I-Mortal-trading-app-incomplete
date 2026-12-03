"""Owned socket handoff and shared handshake/request budget; local fixtures only."""
import os,socket,ssl,struct,threading,time,unittest
import test_provider_tls as tlsfixtures
from provider_authority import AdmissionTlsAcceptedSocket,AdmissionDenied
LOCAL_BUDGET=object()

class AcceptedTests(unittest.TestCase):
    setUpClass=classmethod(tlsfixtures.TlsTests.setUpClass.__func__)
    tearDownClass=classmethod(tlsfixtures.TlsTests.tearDownClass.__func__)
    setUp=tlsfixtures.TlsTests.setUp
    current=tlsfixtures.TlsTests.current
    clock=tlsfixtures.TlsTests.clock
    def make(self,**changes):
        args=dict(authority=self.authority,context=self.server,verify_peer=self.current,monotonic=self.clock,timeout_ms=250);args.update(changes)
        return AdmissionTlsAcceptedSocket(**args)
    def exchange(self,handshake_delay=0,request_delay=0,prepare=None,data=None,inherited_deadline=LOCAL_BUDGET):
        server,client=socket.socketpair();server.settimeout(2);client.settimeout(2);result=[]
        if prepare:prepare(server)
        def serve():
            self.started_at=time.monotonic()
            try:result.append(self.handler.serve(server) if inherited_deadline is LOCAL_BUDGET else self.handler.serve_before(server,inherited_deadline))
            except Exception as exc:result.append(exc)
            finally:self.finished_at=time.monotonic();server.close()
        thread=threading.Thread(target=serve,daemon=True);thread.start();response=b''
        try:
            if handshake_delay:time.sleep(handshake_delay)
            with self.client.wrap_socket(client,server_hostname='authority.test') as secure:
                if request_delay:time.sleep(request_delay)
                secure.sendall(struct.pack('>I',188)+self.f.packet if data is None else data)
                while len(response)<100:
                    chunk=secure.recv(100-len(response))
                    if not chunk:break
                    response+=chunk
        except (OSError,ssl.SSLError):pass
        finally:client.close()
        thread.join(3);self.assertFalse(thread.is_alive(),'owned fixture failed to retire')
        return response,result
    def denied(self,**kwargs):
        response,result=self.exchange(**kwargs);self.assertEqual(response,b'')
        self.assertTrue(any(isinstance(v,AdmissionDenied) for v in result))
        self.assertTrue(all('SENSITIVE_TEST_SENTINEL' not in str(v) for v in result))
    def test_valid_handshake_and_request(self):
        response,result=self.exchange();self.assertEqual(len(response),100);self.assertEqual(result,[True]);self.assertEqual(self.f.signs,1)
    def test_handshake_timeout(self):self.handler=self.make(monotonic=time.monotonic);self.denied(handshake_delay=.35);self.assertEqual(self.f.signs,0)
    def test_handshake_and_request_share_one_budget(self):
        self.handler=self.make(monotonic=time.monotonic);self.denied(handshake_delay=.15,request_delay=.15);self.assertEqual(self.f.signs,0)
    def test_unknown_peer_denies_before_signing(self):
        import dataclasses
        self.authority=dataclasses.replace(self.authority,enrolled_clients=frozenset((b'x'*32,)));self.handler=self.make();self.denied();self.assertEqual(self.f.signs,0)
    def test_peer_revocation(self):self.reject=1;self.denied();self.assertEqual(self.f.signs,0)
    def test_peer_exception_redacted(self):self.error=True;self.denied()
    def test_reuse_denies_before_handshake(self):
        self.exchange();self.denied();self.assertEqual(self.f.signs,1)
    def test_inheritable_socket_denies(self):self.denied(prepare=lambda raw:raw.set_inheritable(True));self.assertEqual(self.peer_calls,0)
    def test_datagram_denies_and_closes(self):
        raw,other=socket.socketpair(type=socket.SOCK_DGRAM)
        try:
            with self.assertRaises(AdmissionDenied):self.handler.serve(raw)
            self.assertEqual(raw.fileno(),-1)
        finally:raw.close();other.close()
    def test_unconnected_socket_denies_and_closes(self):
        raw=socket.socket()
        with self.assertRaises(AdmissionDenied):self.handler.serve(raw)
        self.assertEqual(raw.fileno(),-1)
    def test_closed_socket_denies(self):
        raw=socket.socket();raw.close()
        with self.assertRaises(AdmissionDenied):self.handler.serve(raw)
    def test_non_socket_denies(self):
        with self.assertRaises(AdmissionDenied):self.handler.serve(None)
        self.assertEqual(self.peer_calls,0)
    def test_context_downgrade_denies(self):self.server.verify_mode=ssl.CERT_NONE;self.denied();self.assertEqual(self.peer_calls,0)
    def test_ticket_configuration_change_denies(self):self.server.num_tickets=2;self.denied()
    def test_nan_clock_denies(self):self.tick=float('nan');self.denied();self.assertEqual(self.peer_calls,0)
    def test_backward_clock_denies_before_handshake(self):
        calls=0
        def clock():
            nonlocal calls
            calls+=1;return 20 if calls==1 else 19
        self.handler=self.make(monotonic=clock);self.denied();self.assertEqual(self.peer_calls,0)
    def test_failed_attempt_cannot_retry(self):
        with self.assertRaises(AdmissionDenied):self.handler.serve(None)
        self.denied();self.assertEqual(self.f.signs,0)
    def test_invalid_timeout_enrollment(self):
        with self.assertRaises(AdmissionDenied):self.make(timeout_ms=True)
    def test_missing_peer_port_enrollment(self):
        with self.assertRaises(AdmissionDenied):self.make(verify_peer=None)
    def test_descriptor_count_stable(self):
        before=len(os.listdir('/proc/self/fd'));self.exchange();self.assertEqual(len(os.listdir('/proc/self/fd')),before)

    def test_inherited_deadline_success(self):
        response,result=self.exchange(inherited_deadline=20.1)
        self.assertEqual(len(response),100);self.assertEqual(result,[True]);self.assertEqual(self.f.signs,1)
    def test_invalid_inherited_deadlines_deny_and_close(self):
        for deadline in (None,True,float('nan'),float('inf'),-1,19.9,20.0,20.251):
            with self.subTest(deadline=deadline):
                self.handler=self.make();self.denied(inherited_deadline=deadline);self.assertEqual(self.f.signs,0)
    def test_failed_inherited_attempt_cannot_retry(self):
        self.denied(inherited_deadline=19.0);self.denied(inherited_deadline=20.1);self.assertEqual(self.f.signs,0)
    def test_inherited_deadline_bounds_handshake(self):
        self.handler=self.make(monotonic=time.monotonic,timeout_ms=1000);deadline=time.monotonic()+.1
        self.denied(handshake_delay=.3,inherited_deadline=deadline);self.assertEqual(self.f.signs,0)
        self.assertLessEqual(self.finished_at,deadline+.15)
    def test_inherited_deadline_bounds_request_socket_timeout(self):
        self.handler=self.make(monotonic=time.monotonic,timeout_ms=1000);deadline=time.monotonic()+.2
        self.denied(request_delay=.5,inherited_deadline=deadline);self.assertEqual(self.f.signs,0)
        self.assertLessEqual(self.finished_at,deadline+.2)
    def test_handshake_cannot_restart_request_socket_budget(self):
        self.handler=self.make(monotonic=time.monotonic,timeout_ms=1000)
        self.denied(handshake_delay=.6,request_delay=1.0);self.assertEqual(self.f.signs,0)
        self.assertLessEqual(self.finished_at,self.started_at+1.3)
    def test_unrepresentable_local_deadline_denies(self):
        self.handler=self.make(monotonic=lambda:1e308);self.denied();self.assertEqual(self.f.signs,0)

if __name__=='__main__':unittest.main()
