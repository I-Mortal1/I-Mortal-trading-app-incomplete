"""I_Mortal checkpoint HTTP framing, public in-memory records only."""
import unittest
from unittest.mock import Mock
import test_I_Mortal_checkpoint_budget as fixture


class Tests(unittest.TestCase):
    def handler(self):
        return fixture.Tests('test_normal_public_reply_preserved').handler(lambda:5)

    def reject(self,owner,protocol):
        original=owner.rfile
        owner.rfile=Mock(wraps=original)
        owner.do_POST()
        protocol.handle.assert_not_called()
        owner.rfile.read.assert_not_called()
        self.assertEqual(owner.responses,[503])

    def test_signed_length_denied_before_body(self):
        owner,protocol,raw=self.handler()
        owner.headers.replace_header('Content-Length','+'+str(len(raw)))
        self.reject(owner,protocol)

    def test_whitespace_length_denied_before_body(self):
        for text in (' {}','{} ','\t{}'):
            owner,protocol,raw=self.handler()
            owner.headers.replace_header('Content-Length',text.format(len(raw)))
            self.reject(owner,protocol)

    def test_unicode_digits_denied_before_body(self):
        owner,protocol,raw=self.handler()
        text=''.join(chr(0x0660+int(n)) for n in str(len(raw)))
        owner.headers.replace_header('Content-Length',text)
        self.reject(owner,protocol)

    def test_underscore_length_denied_before_body(self):
        owner,protocol,raw=self.handler()
        text=str(len(raw));owner.headers.replace_header('Content-Length',text[0]+'_'+text[1:])
        self.reject(owner,protocol)

    def test_duplicate_length_denied_before_body(self):
        owner,protocol,raw=self.handler()
        owner.headers['Content-Length']=str(len(raw));self.reject(owner,protocol)

    def test_transfer_encoding_denied_before_body(self):
        for encoding in ('chunked','identity',''):
            owner,protocol,_=self.handler()
            owner.headers['Transfer-Encoding']=encoding;self.reject(owner,protocol)

    def test_missing_zero_negative_over_limit_denied(self):
        for value in (None,'0','-1','16385',''):
            owner,protocol,_=self.handler()
            if value is None:del owner.headers['Content-Length']
            else:owner.headers.replace_header('Content-Length',value)
            self.reject(owner,protocol)

    def test_wrong_route_denied_before_body(self):
        for path in ('/v1/checkpoint?x=1','https://example.test/v1/checkpoint','/v1/checkpoint/'):
            owner,protocol,_=self.handler();owner.path=path;self.reject(owner,protocol)

    def test_duplicate_content_type_denied_before_body(self):
        owner,protocol,_=self.handler()
        owner.headers['Content-Type']='application/json';self.reject(owner,protocol)

    def test_short_body_never_dispatches(self):
        owner,protocol,raw=self.handler()
        owner.headers.replace_header('Content-Length',str(len(raw)+1))
        owner.do_POST();protocol.handle.assert_not_called();self.assertEqual(owner.responses,[503])

    def test_normal_ascii_decimal_preserves_public_reply(self):
        owner,protocol,_=self.handler();owner.do_POST()
        protocol.handle.assert_called_once();self.assertEqual(owner.responses,[200])
        self.assertEqual(owner.wfile.getvalue(),b'{"ok":true}')


if __name__=='__main__':unittest.main()
