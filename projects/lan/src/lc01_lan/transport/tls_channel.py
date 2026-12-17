"""TLS 1.3 transport of bounded, authenticated text and image records."""

import ssl

from lc01_demo.crypto.records import RECORD_FILE_CHUNK, RECORD_TEXT
from lc01_lan.protocol.handshake import RECORD_OVERHEAD
from lc01_lan.transport.framing import LENGTH_PREFIX, ProtocolError, read_exact


MAX_TEXT = 8192
MAX_BINARY = 12 * 1024
_BINARY = 1 << 31
_ALPN_IMAGE = 'lc01-lan-image/1'
_ALPN_TEXT = 'lc01-lan-text/1'

MAX_TLS_RECORD = (1 << 14) + 256


class TlsChannel:
    """Keep TLS records available for the packet inspector while OpenSSL authenticates them."""

    def __init__(self, sock, caller, fingerprint, psk, *, records):
        if not ssl.HAS_PSK:
            raise ProtocolError('当前 Python 构建缺少 TLS 1.3 外部 PSK 支持')
        if records is None or not records.confirmed or records.closed:
            raise ProtocolError('必须先确认业务密钥，再建立安全通道')
        self.sock = sock
        self.records = records
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT if caller else ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.options |= ssl.OP_NO_TICKET
        # Only v2 peers reach TLS. ALPN enables binary messages, not a
        # downgrade: without ALPN the same v2 record keys still protect text.
        if ssl.HAS_ALPN:
            context.set_alpn_protocols([_ALPN_IMAGE, _ALPN_TEXT])
        identity = 'lc01-' + fingerprint.hex()
        if caller:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_psk_client_callback(lambda _hint: (identity, psk))
        else:
            context.num_tickets = 0
            context.set_psk_server_callback(lambda received: psk if received == identity else b'')
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=not caller)

    def _flush(self):
        data = self.outgoing.read()
        if data:
            self.sock.sendall(data)
        return data

    def _read_record(self):
        header = read_exact(self.sock, 5)
        length = int.from_bytes(header[-2:], 'big')
        if not 0 < length <= MAX_TLS_RECORD:
            raise ProtocolError('TLS 记录长度无效')
        record = header + read_exact(self.sock, length)
        self.incoming.write(record)
        return record

    def handshake(self):
        while True:
            try:
                self.tls.do_handshake()
            except ssl.SSLWantReadError:
                self._flush()
                self._read_record()
            else:
                self._flush()
                version, cipher = self.tls.version(), self.tls.cipher()[0]
                if version != 'TLSv1.3' or cipher not in (
                    'TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256', 'TLS_CHACHA20_POLY1305_SHA256'
                ):
                    raise ProtocolError('TLS 协商结果不在演示允许范围内')
                return cipher

    @property
    def images_supported(self):
        return ssl.HAS_ALPN and self.tls.selected_alpn_protocol() == _ALPN_IMAGE

    def send_text(self, text):
        return self._send(text.encode('utf-8'), binary=False)

    def send_binary(self, data):
        return self._send(data, binary=True)

    def _send(self, data, *, binary):
        if binary and not self.images_supported:
            raise ProtocolError('对端不支持图片消息')
        limit = MAX_BINARY if binary else MAX_TEXT
        if not 0 < len(data) <= limit:
            raise ProtocolError(f'单个报文负载应为 1～{limit} 字节')
        data = self.records.encrypt(data, RECORD_FILE_CHUNK if binary else RECORD_TEXT)
        prefix = len(data) | (_BINARY if binary else 0)
        message = LENGTH_PREFIX.pack(prefix) + data
        if self.tls.write(message) != len(message):
            raise ProtocolError('TLS 未完整提交消息')
        return self._flush()

    def receive_text(self):
        value, packet = self.receive_message()
        if not isinstance(value, str):
            raise ProtocolError('收到非文本报文')
        return value, packet

    def receive_message(self):
        plaintext = bytearray()
        records = bytearray()
        while True:
            try:
                data = self.tls.read(MAX_TLS_RECORD)
            except ssl.SSLWantReadError:
                self._flush()
                records.extend(self._read_record())
                if len(records) > 4 * MAX_TLS_RECORD:
                    raise ProtocolError('单条消息占用的 TLS 记录超出上限')
                continue
            if not data:
                raise EOFError('对端已结束安全会话')
            plaintext.extend(data)
            if len(plaintext) < LENGTH_PREFIX.size:
                continue
            prefix = LENGTH_PREFIX.unpack_from(plaintext)[0]
            binary = bool(prefix & _BINARY)
            if binary and not self.images_supported:
                raise ProtocolError('未协商二进制消息')
            length = prefix & ~_BINARY
            limit = MAX_BINARY if binary else MAX_TEXT
            end = LENGTH_PREFIX.size + length
            if not RECORD_OVERHEAD < length <= limit + RECORD_OVERHEAD or len(plaintext) > end:
                raise ProtocolError('消息长度无效')
            if len(plaintext) == end:
                self._flush()
                body = bytes(plaintext[LENGTH_PREFIX.size:])
                body = self.records.decrypt(body, RECORD_FILE_CHUNK if binary else RECORD_TEXT)
                if not 0 < len(body) <= limit:
                    raise ProtocolError('消息负载长度无效')
                return (body if binary else body.decode('utf-8')), bytes(records)
