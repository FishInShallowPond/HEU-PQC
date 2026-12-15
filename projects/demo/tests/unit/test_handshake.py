import unittest

from lc01_demo.crypto.handshake import HandshakeEndpoint, HandshakeMessage
from lc01_demo.crypto.records import TextSecurityError


class HandshakeTests(unittest.TestCase):
    def endpoints(self):
        args = (b'k' * 32, b'public KEM transcript', 'ChaCha20-Poly1305')
        a, b = HandshakeEndpoint('A', *args), HandshakeEndpoint('B', *args)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        return a, b

    def test_application_secret_requires_sending_and_validating_finished(self):
        a, b = self.endpoints()
        public = b'public signing key'
        cipher = a.seal(HandshakeMessage.SIGNING_PUBLIC_KEY, public)
        self.assertNotIn(public, cipher)
        self.assertEqual(b.open(HandshakeMessage.SIGNING_PUBLIC_KEY, cipher), public)
        with self.assertRaises(TextSecurityError):
            a.application_secret()
        b.verify_finished(a.seal_finished())
        with self.assertRaises(TextSecurityError):
            b.application_secret()
        a.verify_finished(b.seal_finished())
        self.assertEqual(a.application_secret(), b.application_secret())
        self.assertEqual(a.transcript_hash, b.transcript_hash)
        self.assertNotEqual(a.send_key_fingerprint, b.send_key_fingerprint)

    def test_tampered_handshake_record_aborts_receiver(self):
        a, b = self.endpoints()
        cipher = bytearray(a.seal(HandshakeMessage.CERTIFICATE_VERIFY, b'signature'))
        cipher[0] ^= 1
        with self.assertRaisesRegex(TextSecurityError, '握手密文认证失败'):
            b.open(HandshakeMessage.CERTIFICATE_VERIFY, bytes(cipher))
        with self.assertRaises(TextSecurityError):
            b.application_secret()
