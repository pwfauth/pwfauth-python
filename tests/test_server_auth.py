import json
from pathlib import Path
import unittest
from unittest.mock import patch
from pwfauth import PwfClient, PwfSecurityError, CryptoEnvelope
from pwfauth.server_auth import verify_reply

class ServerAuthTests(unittest.TestCase):
    def test_real_server_signature_and_tampering_v1(self):
        v = json.loads(Path(__file__).with_name('signed-reply.json').read_text())
        def check(x):
            verify_reply(x['nonce'], x['method'], x['path'], x['request'].encode(), x['status'], x['body'].encode(), x['signature'], version=1)
        check(v)
        for field, value in [('nonce', 'b'*64), ('method', 'GET'), ('path', '/api/auth/heartbeat.php'), ('request', '{}'), ('status', 401), ('body', '{}'), ('signature', ''), ('signature', 'AAAA'), ('signature', '!')]:
            with self.subTest(field=field, value=value), self.assertRaises(PwfSecurityError): check({**v, field:value})
        with self.assertRaises(PwfSecurityError):   # a V1 signature never passes as V2
            verify_reply(v['nonce'], v['method'], v['path'], v['request'].encode(), v['status'], v['body'].encode(), v['signature'])

    def test_real_server_signature_and_tampering_v2(self):
        # PWF-REPLY-V2, signed with the real key: the query string, the Authorization header and the app secret count too
        v = json.loads(Path(__file__).with_name('signed-reply-v2.json').read_text())
        def check(x, version=2):
            verify_reply(x['nonce'], x['method'], x['path'], x['request'].encode(), x['status'], x['body'].encode(), x['signature'],
                         x['authorization'], x['app_secret'], version=version)
        check(v)
        for field, value in [('nonce', 'b'*64), ('method', 'POST'), ('path', '/api/app/text.php'), ('path', '/api/app/text.php?lang=de'),
                             ('authorization', ''), ('authorization', 'Bearer TEST-KEY-0002'), ('app_secret', 'b7c2'*16), ('app_secret', ''),
                             ('request', '{}'), ('status', 401), ('body', '{}'), ('signature', ''), ('signature', 'AAAA')]:
            with self.subTest(field=field, value=value), self.assertRaises(PwfSecurityError): check({**v, field:value})
        with self.assertRaises(PwfSecurityError):   # nor a V2 signature as V1
            check(v, version=1)

    def test_forbidden_origins_and_runtime_mutation(self):
        for url in ['http://pwfauth.com', 'http://127.0.0.1:8080', 'https://evil.test', 'https://pwfauth.com.evil.test', 'https://pwfauth.com@evil.test', 'https://pwfauth.com:444', 'https://pwfauth.com/api']:
            with self.subTest(url=url), self.assertRaises(PwfSecurityError): PwfClient('a'*64, base_url=url)
        client = PwfClient('a'*64)
        client.base_url = 'http://127.0.0.1:8080'
        with self.assertRaises(PwfSecurityError): client.login('anything')

    def test_unsigned_reply_rejected_before_parsing(self):
        class Reply:
            status = 200
            headers = {}
            def read(self, amt=-1): return CryptoEnvelope("a"*64).encrypt('{"success":true,"session_id":"fake"}').encode()
            def __enter__(self): return self
            def __exit__(self, *args): pass
        with patch('urllib.request.OpenerDirector.open', return_value=Reply()):
            client = PwfClient('a'*64)
            with self.assertRaises(PwfSecurityError): client.login('anything')
            self.assertFalse(client.is_signed_in)
