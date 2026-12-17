"""Immutable per-connection choices, independent of the discovery listener."""
from dataclasses import dataclass, replace
from itertools import product
import socket

from lc01_demo.crypto.records import DEFAULT_RECORD_CIPHER, RECORD_CIPHERS
from lc01_demo.device.ch9102 import ResetTiming
from lc01_demo.device.profiles import PROFILES


# PQMagic-std, SHAKE (see device/pqmagic_native/PROVIDER.md). These are not
# FIPS ML-KEM / ML-DSA widths, nor the LC01 fixed-width serial convention.
# Columns: PQMagic symbol family, public key, secret key, ciphertext/signature.
SOFTWARE_KEMS = {
    'kyber512': ('kyber512', 800, 1632, 768),
    'kyber768': ('kyber768', 1184, 2400, 1088),
    'kyber1024': ('kyber1024', 1568, 3168, 1568),
    'aigis-enc1': ('aigis_enc_1', 672, 1568, 736),
    'aigis-enc2': ('aigis_enc_2', 896, 2208, 992),
    'aigis-enc3': ('aigis_enc_3', 992, 2304, 1056),
}
SOFTWARE_SIGNATURES = {
    'dilithium2': ('dilithium2', 1312, 2528, 2420),
    'dilithium3': ('dilithium3', 1952, 4000, 3293),
    'dilithium5': ('dilithium5', 2592, 4864, 4595),
    'aigis-sig1': ('aigis_sig1', 1056, 2448, 1852),
    'aigis-sig2': ('aigis_sig2', 1312, 3376, 2445),
    'aigis-sig3': ('aigis_sig3', 1568, 3888, 3046),
}
KEM_KEYS = tuple(SOFTWARE_KEMS)
SIG_KEYS = tuple(SOFTWARE_SIGNATURES)
CIPHERS = tuple(RECORD_CIPHERS)


def mode_algorithm_choices(software):
    """Both modes expose exactly their shared names; the actual providers differ."""
    return KEM_KEYS, SIG_KEYS


@dataclass(frozen=True)
class Suite:
    identifier: str
    kem: str
    signature: str
    sizes: tuple[int, int, int, int]
    handshake_cipher: str


@dataclass(frozen=True)
class Settings:
    name: str = socket.gethostname()
    port: str = ''
    baud: int = 38580
    reset_ms: int = 20
    software: bool = False
    kem: str = 'kyber512'
    signature: str = 'dilithium2'
    cipher: str = DEFAULT_RECORD_CIPHER

    @property
    def hardware_kem(self):
        # Other KEM profiles all use the same 800/768 B UART path. Never
        # pass these off as full Kyber768/1024 or Aigis-ENC implementations.
        return not self.software and self.kem == 'kyber512'

    @property
    def provider_note(self):
        enc = 'LC01' if self.hardware_kem else '软件'
        sig = '软件' if self.software else 'LC01'
        return f'封装：{enc} · 签名：{sig}'

    @property
    def suite(self):
        if (self.kem not in KEM_KEYS or self.signature not in SIG_KEYS
                or self.cipher not in CIPHERS):
            raise ValueError('不支持的封装、签名或对称算法组合')
        kem, sig = PROFILES[self.kem], PROFILES[self.signature]
        if self.hardware_kem:
            kpk, ct = kem.pk_bytes, kem.ct_bytes
            kp = 'lc01'
        else:
            _, kpk, _, ct = SOFTWARE_KEMS[self.kem]
            kp = 'pqm-shake'
        if self.software:
            _, spk, _, proof = SOFTWARE_SIGNATURES[self.signature]
            sp = 'pqm-shake'
        else:
            spk, proof = sig.pk_bytes, sig.signature_bytes
            sp = 'lc01'
        # Provider separation is deliberate: LC01 profile names and widths
        # alone are not an assertion of interoperability with PQMagic.
        identifier = f'lan2/{kp}:{self.kem}/{sp}:{self.signature}/{self.cipher}'
        return Suite(identifier, kem.name, sig.name, (kpk, ct, spk, proof), self.cipher)

    def validate_listener(self):
        if (not self.name.strip() or not self.name.isprintable()
                or len(self.name.encode('utf-8')) > 64):
            raise ValueError('设备名称须为 1～64 字节可打印字符')

    def validate(self):
        self.validate_listener()
        _ = self.suite
        if not self.software:
            if not self.port.strip():
                raise ValueError('请先选择本机 CH9102F 串口')
            if not 1 <= self.baud <= 4_000_000:
                raise ValueError('波特率超出范围')
            ResetTiming(self.reset_ms)


HARDWARE = Settings().suite
SOFTWARE = Settings(software=True).suite

# Whitelist complete combinations rather than interpreting remote strings as
# native symbols, local paths, device names or serial options.
_OFFERS = {
    Settings(software=sw, kem=k, signature=s, cipher=c).suite.identifier: (sw, k, s, c)
    for sw, k, s, c in product((False, True), KEM_KEYS, SIG_KEYS, CIPHERS)
}


def requested_settings(local, identifier):
    """Build an offer for explicit user approval, not a change to local defaults."""
    if not isinstance(identifier, str) or identifier not in _OFFERS:
        raise ValueError('对端请求了不支持的算法套件')
    sw, kem, sig, cipher = _OFFERS[identifier]
    return replace(local, software=sw, kem=kem, signature=sig, cipher=cipher)
