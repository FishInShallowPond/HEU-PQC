"""Narrow ctypes bindings for the pinned PQMagic-std Windows build.

No algorithm name obtained from the wire is passed to the loader. All lengths
come from the pinned C ABI; input lengths are checked before each native call.
"""
import ctypes as c
from functools import lru_cache
import hashlib
from pathlib import Path

from lc01_lan.config import SOFTWARE_KEMS, SOFTWARE_SIGNATURES


_P = c.POINTER(c.c_ubyte)
_N = c.c_size_t


def _buffer(size):
    return (c.c_ubyte * size)()


def _checked(data, size):
    if not isinstance(data, bytes) or len(data) != size:
        raise ValueError('密码运算输入长度或格式不符')
    return (c.c_ubyte * size).from_buffer_copy(data)


def _clear(buffer):
    if buffer is not None:
        c.memset(buffer, 0, c.sizeof(buffer))


@lru_cache(maxsize=1)
def _library():
    root = Path(__file__).resolve().parent / 'pqmagic_native'
    dll = root / 'libpqmagic_std.dll'
    try:
        expected = (root / 'SHA256SUMS').read_text(encoding='ascii').split()[0]
        if hashlib.sha256(dll.read_bytes()).hexdigest().upper() != expected.upper():
            raise RuntimeError('PQMagic 软件密码库校验失败，已拒绝加载')
        # Absolute path only. Do not fall back to another DLL on PATH.
        return c.CDLL(str(dll))
    except (OSError, IndexError, UnicodeError) as exc:
        raise RuntimeError('缺少随程序提供的 PQMagic 软件密码库或版本不兼容') from exc


def _function(prefix, operation, *arguments):
    # Resolve a private function object so concurrent sessions cannot change
    # one another's function prototypes.
    try:
        func = _library()[f'pqmagic_{prefix}_std_{operation}']
    except AttributeError as exc:
        raise RuntimeError('PQMagic 算法接口缺失，无法建立会话') from exc
    func.argtypes = arguments
    func.restype = c.c_int
    return func


def _keypair(profile):
    name, pk_size, sk_size, _ = profile
    public, private = _buffer(pk_size), _buffer(sk_size)
    if _function(name, 'keypair', _P, _P)(public, private) != 0:
        _clear(private)
        raise RuntimeError('PQMagic 生成密钥失败')
    return bytes(public), private


class SoftwareEndpoint:
    """One software signing/KEM context per handshake, never a protocol simulator."""

    def __init__(self, kem='kyber512', signature='dilithium2'):
        self._kem = SOFTWARE_KEMS[kem]
        self._sig = SOFTWARE_SIGNATURES[signature]
        self._kem_key = self._sign_key = None

    def close(self):
        _clear(self._kem_key)
        _clear(self._sign_key)
        self._kem_key = self._sign_key = None

    def key_share(self):
        _clear(self._kem_key)
        public, self._kem_key = _keypair(self._kem)
        return public

    def encapsulate(self, public):
        name, pk_size, _, ct_size = self._kem
        pk = _checked(public, pk_size)
        ct, secret = _buffer(ct_size), _buffer(32)
        try:
            if _function(name, 'enc', _P, _P, _P)(ct, secret, pk) != 0:
                raise RuntimeError('PQMagic 封装失败')
            return bytes(ct), bytes(secret)
        finally:
            _clear(secret)

    def decapsulate(self, ciphertext):
        if self._kem_key is None:
            raise RuntimeError('缺少本次会话的解封装私钥')
        name, _, _, ct_size = self._kem
        secret = _buffer(32)
        try:
            ct = _checked(ciphertext, ct_size)
            if _function(name, 'dec', _P, _P, _P)(secret, ct, self._kem_key) != 0:
                raise RuntimeError('PQMagic 解封装失败')
            return bytes(secret)
        finally:
            _clear(secret)
            _clear(self._kem_key)
            self._kem_key = None

    def signing_key(self):
        _clear(self._sign_key)
        public, self._sign_key = _keypair(self._sig)
        return public

    @property
    def _context(self):
        # Aigis-Sig's public API takes a separate (empty here) context.
        return ((_P, _N), (None, 0)) if self._sig[0].startswith('aigis_') else ((), ())

    def sign(self, message):
        if self._sign_key is None:
            raise RuntimeError('缺少本次会话的签名私钥')
        name, _, _, size = self._sig
        context_types, context = self._context
        data = _checked(message, 33)
        out, length = _buffer(size), _N()
        try:
            sign = _function(name, 'signature', _P, c.POINTER(_N), _P, _N, *context_types, _P)
            result = sign(out, c.byref(length), data, len(data), *context, self._sign_key)
            if result != 0 or length.value != size:
                raise RuntimeError('PQMagic 签名失败或长度异常')
            return bytes(out)
        finally:
            _clear(self._sign_key)
            self._sign_key = None

    def verify(self, public, signature, message):
        name, pk_size, _, sig_size = self._sig
        context_types, context = self._context
        pk = _checked(public, pk_size)
        proof = _checked(signature, sig_size)
        data = _checked(message, 33)
        verify = _function(name, 'verify', _P, _N, _P, _N, *context_types, _P)
        return verify(proof, len(proof), data, len(data), *context, pk) == 0
