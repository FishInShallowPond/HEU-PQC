import unittest

from lc01_demo.device.profiles import PROFILES
from lc01_demo.device.simulation import SimulatedTransport
from lc01_lan.device.crypto_backend import HardwareEndpoint


class CryptoBackendTests(unittest.TestCase):
    def test_lc01_adapter_preserves_field_order_and_resets_for_both_signatures(self):
        class ResettingTransport(SimulatedTransport):
            def __init__(self):
                super().__init__(PROFILES['kyber512'])
                self.resets = []
                self.connect()

            def reset_lc01(self, timing):
                self.pk = self.sk = b''
                self.resets.append(timing.high_ms)

        transport_a, transport_b = ResettingTransport(), ResettingTransport()
        a = HardwareEndpoint(transport_a, 20, lambda _message: None)
        b = HardwareEndpoint(transport_b, 30, lambda _message: None)
        ciphertext, secret = a.encapsulate(b.key_share())
        self.assertEqual(b.decapsulate(ciphertext), secret)
        message = b'\x31' * 33
        public_a = a.signing_key()
        self.assertTrue(b.verify(public_a, a.sign(message), message))
        public_b = b.signing_key()
        self.assertTrue(a.verify(public_b, b.sign(message), message))
        self.assertEqual(transport_a.resets, [20, 20, 20])
        self.assertEqual(transport_b.resets, [30, 30, 30])
