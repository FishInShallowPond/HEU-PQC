"""Versioned LC01 invitation, authentication and TLS PSK derivation."""

from enum import IntEnum
import hashlib
import hmac
import json
import secrets
import struct

from lc01_demo.crypto.handshake import HandshakeEndpoint, HandshakeMessage
from lc01_demo.crypto.records import HEADER, MAX_SESSION_BYTES, TAG_BYTES, SecureEndpoint

from lc01_lan.config import requested_settings
from lc01_lan.transport.framing import LENGTH_PREFIX, ProtocolError, read_exact


VERSION = 'LC01-LAN/2'
RECORD_OVERHEAD = HEADER.size + TAG_BYTES
FRAME_HEADER = struct.Struct('!BI')


class Kind(IntEnum):
    HELLO = 1
    REPLY = 2
    SIGNING_KEY = 3
    SIGNATURE = 4
    FINISHED = 5
    CONFIRMED = 6
    DECLINED = 7
    INCOMPATIBLE = 8
    RECORD_CONFIRMATION = 9


class ApplicationRecords(SecureEndpoint):
    """The Demo record layer, with keys distinct from the TLS PSK."""

    @property
    def remaining_bytes(self):
        return MAX_SESSION_BYTES - self._tx_bytes


def send_frame(sock, kind, body):
    sock.sendall(FRAME_HEADER.pack(kind, len(body)) + body)


def receive_frame(sock, kind, limit):
    actual, length = FRAME_HEADER.unpack(read_exact(sock, FRAME_HEADER.size))
    if actual == Kind.DECLINED and not length:
        raise ProtocolError('对端拒绝了会话或指纹确认')
    if actual == Kind.INCOMPATIBLE and not length:
        raise ProtocolError('双方没有兼容的协议版本或算法套件')
    if actual != kind or not 0 < length <= limit:
        raise ProtocolError('握手消息类型或长度无效')
    return read_exact(sock, length)


def _json(values):
    return json.dumps(values, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def _field(raw, field, size):
    try:
        data = raw[field]
        if not isinstance(data, str) or len(data) != 2 * size:
            raise ValueError()
        result = bytes.fromhex(data)
        if len(result) != size:
            raise ValueError()
        return result
    except (KeyError, ValueError) as exc:
        raise ProtocolError('握手字段格式无效') from exc


def parse_hello(body, suite):
    name, key_share, _ = parse_invitation(body, suite)
    return name, key_share


def _decode_invitation(body):
    try:
        parsed = json.loads(body)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ProtocolError('无法解析会话邀请') from exc
    if not isinstance(parsed, dict) or parsed.get('version') != VERSION:
        raise ProtocolError('对端协议版本不兼容，请在两端使用新版 LAN 程序')
    return parsed


def settings_for_invitation(body, local):
    """The UI must display and explicitly accept the proposed per-call mode.

    No incoming device address, port or hardware configuration replaces ours.
    The exact proposal is re-checked against the raw transcript at handshake.
    """
    offers = _decode_invitation(body).get('suites')
    if not isinstance(offers, list) or len(offers) != 1:
        raise ProtocolError('邀请须包含一套明确的算法配置')
    try:
        return requested_settings(local, offers[0])
    except ValueError as exc:
        raise ProtocolError(str(exc)) from exc


def parse_invitation(body, suite):
    parsed = _decode_invitation(body)
    if parsed.get('suites') != [suite.identifier]:
        raise ProtocolError('请求的模式或算法与已确认配置不一致')
    name = parsed.get('name')
    if not isinstance(name, str) or not name.strip() or not name.isprintable() or len(name.encode('utf-8')) > 64:
        raise ProtocolError('对端设备名无效')
    _field(parsed, 'random', 32)
    # Optional UI routing hint. It is not an identity or proof of ownership.
    port = parsed.get('listen_port')
    if type(port) is not int or not 1 <= port <= 65535:
        port = None
    return name, _field(parsed, 'key_share', suite.sizes[0]), port


def _signature_input(role, handshake):
    digest = hashlib.sha256(b'LC01-LAN-v2/signature/' + role.encode('ascii') +
                            handshake.transcript_hash).digest()
    return b'\x31' + digest


def _send_authentication(sock, device, handshake, role):
    public = device.signing_key()
    send_frame(sock, Kind.SIGNING_KEY, handshake.seal(HandshakeMessage.SIGNING_PUBLIC_KEY, public))
    signature = device.sign(_signature_input(role, handshake))
    send_frame(sock, Kind.SIGNATURE, handshake.seal(HandshakeMessage.CERTIFICATE_VERIFY, signature))
    send_frame(sock, Kind.FINISHED, handshake.seal_finished())


def _receive_authentication(sock, device, handshake, role, suite):
    _, _, key_size, signature_size = suite.sizes
    public = handshake.open(HandshakeMessage.SIGNING_PUBLIC_KEY,
                            receive_frame(sock, Kind.SIGNING_KEY, key_size + 16))
    proof = _signature_input(role, handshake)
    signature = handshake.open(HandshakeMessage.CERTIFICATE_VERIFY,
                               receive_frame(sock, Kind.SIGNATURE, signature_size + 16))
    if len(public) != key_size or len(signature) != signature_size:
        raise ProtocolError('对端签名数据长度无效')
    if not device.verify(public, signature, proof):
        raise ProtocolError('对端会话签名未通过验证')
    handshake.verify_finished(receive_frame(sock, Kind.FINISHED, 48))


def authenticate(sock, settings, device, caller, status, confirm, incoming_hello=None, *,
                 listen_port=None, with_records=True):
    if not with_records:
        raise ProtocolError('新版 LAN 会话要求启用业务记录保护')
    suite = settings.suite
    role, peer_role = ('B', 'A') if caller else ('A', 'B')
    if caller:
        fields = {'version': VERSION, 'name': settings.name, 'suites': [suite.identifier],
                  'random': secrets.token_hex(32), 'key_share': device.key_share().hex()}
        if listen_port is not None:
            fields['listen_port'] = listen_port
        hello = _json(fields)
        send_frame(sock, Kind.HELLO, hello)
        status('会话邀请已发出 · 等待对端接听')
        reply = receive_frame(sock, Kind.REPLY, 4096)
        try:
            selected = json.loads(reply)
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise ProtocolError('无法解析握手回复') from exc
        if (not isinstance(selected, dict) or selected.get('version') != VERSION
                or selected.get('suite') != suite.identifier):
            raise ProtocolError('对端选择了不兼容的套件')
        _field(selected, 'random', 32)
        secret = device.decapsulate(_field(selected, 'ciphertext', suite.sizes[1]))
    else:
        hello = incoming_hello
        _, peer_key = parse_hello(hello, suite)
        ciphertext, secret = device.encapsulate(peer_key)
        reply = _json({'version': VERSION, 'suite': suite.identifier, 'random': secrets.token_hex(32),
                       'ciphertext': ciphertext.hex()})
        send_frame(sock, Kind.REPLY, reply)

    status(f'算法套件已确定 · {suite.kem} / {suite.signature} / {suite.handshake_cipher}')
    status('共享秘密已建立 · 派生双向握手密钥')
    transcript = b'LC01-LAN-v2\x00' + LENGTH_PREFIX.pack(len(hello)) + hello + reply
    with HandshakeEndpoint(role, secret, transcript, suite.handshake_cipher) as handshake:
        if caller:
            _receive_authentication(sock, device, handshake, peer_role, suite)
            _send_authentication(sock, device, handshake, role)
        else:
            _send_authentication(sock, device, handshake, role)
            _receive_authentication(sock, device, handshake, peer_role, suite)
        status('对端验签与 Finished 校验通过 · 等待双方核对会话指纹')
        fingerprint = handshake.transcript_hash
        application = handshake.application_secret()

    if not confirm(fingerprint.hex().upper()):
        send_frame(sock, Kind.DECLINED, b'')
        raise ProtocolError('本端未确认会话指纹')
    label = b'LC01-LAN-v2/confirmed/'
    send_frame(sock, Kind.CONFIRMED, hmac.digest(application, label + role.encode(), 'sha256'))
    expected = hmac.digest(application, label + peer_role.encode(), 'sha256')
    if not hmac.compare_digest(receive_frame(sock, Kind.CONFIRMED, 32), expected):
        raise ProtocolError('对端指纹确认校验失败')
    # Do not use the TLS PSK as an application key. Derive sibling secrets,
    # then let the Demo record layer separate directions, nonces and counters.
    psk = hmac.digest(application, b'LC01-LAN-v2/tls-psk/' + fingerprint, 'sha256')
    secret = hmac.digest(application, b'LC01-LAN-v2/record-secret/' + fingerprint, 'sha256')
    salt = hashlib.sha256(b'LC01-LAN-v2/record-salt/' + fingerprint).digest()
    records = ApplicationRecords(role, secret, fingerprint[:16], salt, fingerprint,
                                 symmetric_algorithm=settings.cipher)
    try:
        send_frame(sock, Kind.RECORD_CONFIRMATION, records.confirmation())
        records.verify_confirmation(receive_frame(sock, Kind.RECORD_CONFIRMATION, 32))
        status('双方已确认会话指纹和业务密钥 · 建立 TLS 1.3 安全通道')
        return fingerprint, psk, records
    except BaseException:
        records.close()
        raise
