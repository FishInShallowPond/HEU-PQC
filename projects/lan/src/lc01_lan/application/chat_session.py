"""One peer session, from invitation and trust confirmation to text and image exchange."""

from pathlib import Path
import queue
import select
import socket
import ssl
import threading
import time

from lc01_lan.application.media import MAX_IMAGE_BYTES, ImageExchange, ImageRequest
from lc01_lan.device.crypto_backend import open_endpoint
from lc01_lan.protocol.handshake import (
    Kind, authenticate, parse_invitation, receive_frame, send_frame, settings_for_invitation,
)
from lc01_lan.transport.framing import ProtocolError
from lc01_lan.transport.tls_channel import MAX_TEXT, TlsChannel


class Session:
    """A single socket worker. UI actions and socket IO run on separate threads."""

    def __init__(self, settings, emit, *, peer=None, incoming=None, listen_port=None):
        self.settings = settings
        self.emit = emit
        self.peer = peer
        self.listen_port = listen_port
        self.socket = incoming
        self.caller = peer is not None
        self.ready = threading.Event()
        self.stopped = threading.Event()
        self.outbox = queue.Queue(maxsize=8)
        self.images_supported = False
        self.image_pending = threading.Event()
        self.decision = queue.Queue(maxsize=1)
        self.waiting_for = None
        self.worker = threading.Thread(target=self._run)

    def start(self):
        self.worker.start()

    def _event(self, kind, **values):
        return self.emit(kind, session=self, **values)

    def _progress(self, message):
        if self.stopped.is_set():
            raise EOFError('本端结束了会话')
        self._event('progress', message=message)

    def choose(self, stage, accepted):
        if stage != self.waiting_for or self.stopped.is_set():
            return
        try:
            self.decision.put_nowait(accepted)
        except queue.Full:
            return

    def _ask(self, stage, **values):
        self.waiting_for = stage
        self._event(stage, **values)
        try:
            # The worker also watches remote cancellation while the UI waits.
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                if self.stopped.is_set():
                    return False
                try:
                    return self.decision.get(timeout=0.1)
                except queue.Empty:
                    readable, _, _ = select.select([self.socket], [], [], 0)
                    if readable:
                        pending = self.socket.recv(1, socket.MSG_PEEK)
                        if not pending:
                            raise EOFError('对端已断开')
                        if pending[0] == Kind.DECLINED:
                            raise ProtocolError('对端拒绝了会话或指纹确认')
            return False
        finally:
            self.waiting_for = None

    def send(self, text):
        if not self.ready.is_set() or self.stopped.is_set():
            raise ProtocolError('安全会话尚未建立')
        if not text.strip() or len(text.encode('utf-8')) > MAX_TEXT:
            raise ProtocolError(f'请输入文本，单条消息最多 {MAX_TEXT} 字节')
        try:
            self.outbox.put_nowait(text)
        except queue.Full as exc:
            raise ProtocolError('待发送消息较多，请稍候') from exc

    def send_image(self, source):
        """Queue one local path or encoded image. Only the socket worker does I/O."""
        if not self.ready.is_set() or self.stopped.is_set():
            raise ProtocolError('安全会话尚未建立')
        if not self.images_supported:
            raise ProtocolError('对端版本不支持图片消息')
        if self.image_pending.is_set():
            raise ProtocolError('请等待上一张图片发送完成')
        if not isinstance(source, (str, Path, bytes)):
            raise ProtocolError('请选择图片文件')
        if isinstance(source, bytes) and not 0 < len(source) <= MAX_IMAGE_BYTES:
            raise ProtocolError('图片为空或超过 16 MiB')
        self.image_pending.set()
        try:
            self.outbox.put_nowait(ImageRequest(source))
        except queue.Full as exc:
            self.image_pending.clear()
            raise ProtocolError('待发送消息较多，请稍候') from exc

    def close(self):
        self.ready.clear()
        self.stopped.set()
        if self.socket:
            try:
                self.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _connect(self):
        if not self.caller:
            return
        self._progress('正在连接 ' + self.peer.name)
        for address in self.peer.addresses:
            if self.stopped.is_set():
                raise EOFError('连接已取消')
            try:
                self.socket = socket.create_connection((address, self.peer.port), timeout=3)
                return
            except OSError:
                continue
        raise ConnectionError('无法连通对端 TCP 地址')

    def _run(self):
        reason = '会话已结束'
        failed = False
        established = False
        records = None
        try:
            self._connect()
            # The caller initializes its board and reads the KEM public key
            # before sending HELLO. Do not charge that to a short LAN timeout.
            self.socket.settimeout(30)
            hello = None
            if not self.caller:
                hello = receive_frame(self.socket, Kind.HELLO, 8192)
                try:
                    self.settings = settings_for_invitation(hello, self.settings)
                    name, _, port = parse_invitation(hello, self.settings.suite)
                except ProtocolError:
                    send_frame(self.socket, Kind.INCOMPATIBLE, b'')
                    raise
                address = self.socket.getpeername()[0]
                if not self._ask('invite', peer_name=name, address=address, listen_port=port):
                    send_frame(self.socket, Kind.DECLINED, b'')
                    raise ProtocolError('本端拒绝或未接听')
            self.settings.validate()
            self.socket.settimeout(240)
            with open_endpoint(self.settings, self._progress) as device:
                fingerprint, psk, records = authenticate(
                    self.socket, self.settings, device, self.caller, self._progress,
                    lambda value: self._ask('fingerprint', value=value), hello,
                    listen_port=self.listen_port, with_records=True,
                )
            channel = TlsChannel(self.socket, self.caller, fingerprint, psk, records=records)
            cipher = channel.handshake()
            self.socket.settimeout(10)
            if self.stopped.is_set():
                return
            established = True
            self.images_supported = channel.images_supported
            if self.images_supported:
                self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.ready.set()
            self._event('ready', cipher=cipher, fingerprint=fingerprint.hex().upper())
            self._chat(channel, cipher)
        except Exception as exc:
            if not self.stopped.is_set():
                failed = not (established and isinstance(exc, (EOFError, ssl.SSLZeroReturnError)))
                reason = str(exc) or type(exc).__name__
        finally:
            self.ready.clear()
            self.stopped.set()
            self.image_pending.clear()
            if records is not None:
                records.close()
            if self.socket:
                self.socket.close()
            self._event('ended', reason=reason, failed=failed)

    def _chat(self, channel, cipher):
        def image_event(kind, **data):
            if data['outgoing'] and kind in ('message', 'image_error'):
                self.image_pending.clear()
            if kind == 'message':
                image = data['image']
                data.update(text=f'[图片] {image.format} {image.width} × {image.height}', cipher=cipher)
            return self._event(kind, **data)

        images = ImageExchange(channel, image_event)
        while not self.stopped.is_set():
            images.expire()
            try:
                outgoing = self.outbox.get_nowait()
            except queue.Empty:
                outgoing = None
            if isinstance(outgoing, ImageRequest):
                images.start(outgoing)
            elif outgoing is not None:
                ciphertext = channel.send_text(outgoing)
                self._event('message', outgoing=True, text=outgoing, packet=ciphertext, cipher=cipher)
            readable, _, _ = select.select([self.socket], [], [], 0.06)
            if readable:
                value, ciphertext = channel.receive_message()
                if isinstance(value, bytes):
                    images.receive(value, ciphertext)
                else:
                    self._event('message', outgoing=False, text=value, packet=ciphertext, cipher=cipher)
