"""Directional keys and transcript confirmation for the local LC01 demonstration."""
import hashlib
import hmac
from enum import IntEnum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from lc01_demo.crypto.records import TextSecurityError, record_cipher


class HandshakeMessage(IntEnum):
    SIGNING_PUBLIC_KEY = 1
    CERTIFICATE_VERIFY = 2
    FINISHED = 3


_CONTEXT = b'LC01-HANDSHAKE-v1\x00'
_LABELS = {'A': b'A>B', 'B': b'B>A'}


def _expand(secret, label, transcript, size):
    return HKDFExpand(hashes.SHA256(), size, _CONTEXT + label + b'\x00' + transcript).derive(secret)


class HandshakeEndpoint:
    """One endpoint's transient state. Application secrets require both Finished messages."""

    def __init__(self, role, shared_secret, kem_transcript, algorithm):
        cipher, key_size = record_cipher(algorithm)
        initial = hashlib.sha256(_CONTEXT + algorithm.encode('ascii') + b'\x00' + kem_transcript).digest()
        secret = hmac.digest(initial, shared_secret, 'sha256')
        self._application_root = _expand(secret, b'application root', initial, 32)
        self._transcript = hashlib.sha256(initial)
        self._send_label = _LABELS[role]
        self._receive_label = _LABELS['B' if role == 'A' else 'A']
        send_key = _expand(secret, b'handshake key/' + self._send_label, initial, key_size)
        receive_key = _expand(secret, b'handshake key/' + self._receive_label, initial, key_size)
        self._send_cipher = cipher(send_key)
        self._receive_cipher = cipher(receive_key)
        self.send_key_fingerprint = hashlib.sha256(send_key).hexdigest().upper()
        self._send_finished_key = _expand(secret, b'finished key/' + self._send_label, initial, 32)
        self._receive_finished_key = _expand(secret, b'finished key/' + self._receive_label, initial, 32)
        self._send_sequence = self._receive_sequence = 0
        self._sent_finished = self._received_finished = False

    @property
    def transcript_hash(self):
        return self._transcript.digest()

    def _authenticated_header(self, direction, message, sequence):
        return _CONTEXT + direction + bytes([message]) + sequence.to_bytes(8, 'big') + self.transcript_hash

    def _append(self, direction, message, plaintext):
        self._transcript.update(direction + bytes([message]) + len(plaintext).to_bytes(4, 'big') + plaintext)

    def seal(self, message, plaintext):
        if self._send_cipher is None or self._sent_finished:
            raise TextSecurityError('handshake_state', '此方向已结束握手')
        sequence = self._send_sequence
        header = self._authenticated_header(self._send_label, message, sequence)
        self._send_sequence += 1
        ciphertext = self._send_cipher.encrypt(sequence.to_bytes(12, 'big'), plaintext, header)
        self._append(self._send_label, message, plaintext)
        return ciphertext

    def open(self, message, ciphertext):
        if self._receive_cipher is None or self._received_finished:
            raise TextSecurityError('handshake_state', '此方向已结束握手')
        sequence = self._receive_sequence
        header = self._authenticated_header(self._receive_label, message, sequence)
        try:
            plaintext = self._receive_cipher.decrypt(sequence.to_bytes(12, 'big'), ciphertext, header)
        except InvalidTag as exc:
            self.close()
            raise TextSecurityError('handshake_authentication_failed', '握手密文认证失败') from exc
        self._receive_sequence += 1
        self._append(self._receive_label, message, plaintext)
        return plaintext

    def seal_finished(self):
        proof = hmac.digest(self._send_finished_key, self.transcript_hash, 'sha256')
        ciphertext = self.seal(HandshakeMessage.FINISHED, proof)
        self._sent_finished = True
        return ciphertext

    def verify_finished(self, ciphertext):
        expected = hmac.digest(self._receive_finished_key, self.transcript_hash, 'sha256')
        proof = self.open(HandshakeMessage.FINISHED, ciphertext)
        if not hmac.compare_digest(proof, expected):
            self.close()
            raise TextSecurityError('finished_failed', '对端 Finished 验证失败')
        self._received_finished = True

    def application_secret(self):
        if not self._application_root or not self._sent_finished or not self._received_finished:
            raise TextSecurityError('handshake_state', '完成双向 Finished 后才能派生应用秘密')
        return _expand(self._application_root, b'application secret', self.transcript_hash, 32)

    def close(self):
        self._send_cipher = self._receive_cipher = None
        self._application_root = self._send_finished_key = self._receive_finished_key = b''

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
