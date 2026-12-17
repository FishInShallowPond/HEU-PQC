"""Single-endpoint crypto operations, backed by LC01 or real software primitives."""

from contextlib import contextmanager

from lc01_demo.device.ch9102 import ResetTiming
from lc01_demo.device.profiles import PROFILES
from lc01_demo.device.protocol import ChipClient, SerialTransport, normal_order

from lc01_lan.device.software_provider import SoftwareEndpoint


class HardwareEndpoint:
    def __init__(self, transport, reset_ms, status, *, signature='dilithium2'):
        self.signature = signature
        self.kem_private = b''
        self.client = ChipClient(transport, PROFILES['kyber512'], 1)
        self.timing = ResetTiming(reset_ms)
        self.status = status

    def _initialize(self, profile):
        self.status('本机 GPIO4 复位 · 初始化 ' + PROFILES[profile].name)
        self.client.initialize(PROFILES[profile], reset_timing=self.timing)

    def key_share(self):
        self._initialize('kyber512')
        self.client.generate_keypair()
        try:
            self.kem_private = self.client.read_private_key()
        except Exception as exc:
            raise RuntimeError('LC01 读取解封装私钥失败') from exc
        return normal_order(self.client.read_public_key())

    def encapsulate(self, public):
        self._initialize('kyber512')
        self.client.write_public_key(normal_order(public))
        try:
            ciphertext, secret = self.client.encapsulate()
        except Exception as exc:
            raise RuntimeError('LC01 封装失败') from exc
        return normal_order(ciphertext), normal_order(secret)

    def decapsulate(self, ciphertext):
        try:
            self.client.write_private_key(self.kem_private)
            return normal_order(self.client.decapsulate(normal_order(ciphertext)))
        except Exception as exc:
            raise RuntimeError('LC01 解封装失败') from exc
        finally:
            self.kem_private = b''

    def signing_key(self):
        self._initialize(self.signature)
        self.client.generate_keypair()
        return normal_order(self.client.read_public_key())

    def sign(self, message):
        # Preserve the firmware load-key command sequence already verified by Demo.
        try:
            self.client.write_private_key(self.client.read_private_key())
        except Exception as exc:
            raise RuntimeError('LC01 装载签名私钥失败') from exc
        return normal_order(self.client.sign(message))

    def verify(self, public, signature, message):
        self._initialize(self.signature)
        self.client.write_public_key(normal_order(public))
        ok, _ = self.client.verify(normal_order(signature), message)
        return ok


class CoordinatedEndpoint:
    """Use PQMagic for a selected non-chip KEM and the real LC01 for signatures."""

    def __init__(self, software, hardware):
        self.key_share = software.key_share
        self.encapsulate = software.encapsulate
        self.decapsulate = software.decapsulate
        self.signing_key = hardware.signing_key
        self.sign = hardware.sign
        self.verify = hardware.verify


@contextmanager
def open_endpoint(settings, status):
    settings.validate()
    status(settings.provider_note)
    software = SoftwareEndpoint(settings.kem, settings.signature)
    try:
        if settings.software:
            yield software
            return
        # No simulated transport, and no automatic fallback on UART failure.
        transport = SerialTransport(settings.port, baudrate=settings.baud)
        chip = HardwareEndpoint(transport, settings.reset_ms, status, signature=settings.signature)
        transport.connect()
        try:
            if settings.hardware_kem:
                yield chip
            else:
                yield CoordinatedEndpoint(software, chip)
        finally:
            chip.kem_private = b''
            transport.close()
    finally:
        software.close()
