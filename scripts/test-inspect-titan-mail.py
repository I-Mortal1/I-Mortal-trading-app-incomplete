"""Offline checks for the public mail diagnostic; no provider authentication."""
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('mail_probe', Path(__file__).with_name('inspect-titan-mail.py'))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class PublicMailProbeTests(unittest.TestCase):
    def test_reply_requires_matching_bounded_complete_smtp_lines(self):
        self.assertEqual(probe.reply(io.BytesIO(b'250-server\r\n250 AUTH PLAIN\r\n'), 250),
                         [b'server', b'AUTH PLAIN'])
        for data in (b'', b'250 missing-crlf\n', b'550 failed\r\n',
                     b'250 ' + b'x' * 1024 + b'\r\n', b'250-more\r\n' * 33):
            with self.subTest(data=data[:30]), self.assertRaises(ValueError):
                probe.reply(io.BytesIO(data), 250)

    def test_non_public_peers_never_connect(self):
        with patch.object(probe.socket, 'create_connection') as connect:
            for ip in ('127.0.0.1', '10.0.0.1', '::1', '224.0.0.1', 'fe80::1%eth0'):
                self.assertFalse(probe.peer(ip)['tls_hostname_and_chain_verified'])
            connect.assert_not_called()

    def test_queries_and_redirects_cannot_change_destination(self):
        with self.assertRaises(ValueError):
            probe.dns(('arbitrary.invalid', 'A', 1))
        self.assertIsNone(probe.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://other.invalid'))

    def test_observations_never_approve_or_authenticate(self):
        def fake(query):
            return dict(name=query[0], type=query[1], status=0, answers=[])
        with patch.object(probe, 'dns', side_effect=fake), patch.object(probe, 'peer') as peer:
            result = probe.inspect()
            peer.assert_not_called()
        for field in ('mailbox_authenticated', 'credential_requested', 'message_sent',
                      'route_approved', 'sender_domain_authentication_verified',
                      'production_ready', 'registration_activated'):
            self.assertIs(result[field], False)


if __name__ == '__main__':
    unittest.main()
