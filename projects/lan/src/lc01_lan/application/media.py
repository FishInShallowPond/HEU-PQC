"""Bounded, in-memory picture messages over an authenticated LAN session."""

from dataclasses import dataclass, field
import hashlib
import io
from pathlib import Path
import secrets
import struct
import threading
import time

from PIL import Image, ImageOps

from lc01_demo.media.images import MAX_IMAGE_BYTES, MAX_IMAGE_PIXELS, MAX_IMAGE_SIDE
from lc01_lan.transport.framing import ProtocolError
from lc01_lan.transport.tls_channel import MAX_BINARY


_SUFFIX = {'PNG': '.png', 'JPEG': '.jpg', 'WEBP': '.webp'}
_DECODERS = threading.BoundedSemaphore(2)
_DATA, _ACK, _REJECT, _BUSY = 1, 2, 3, 4
# Every data frame describes its own transfer, offset, total and file digest.
_BLOCK = struct.Struct('!B8sII32s')
_REPLY = struct.Struct('!B8sI')
_CHUNK = MAX_BINARY - _BLOCK.size
_TIMEOUT = 45


@dataclass(frozen=True, slots=True)
class ImageRequest:
    source: str | Path | bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class ChatImage:
    data: bytes = field(repr=False)
    thumbnail: bytes = field(repr=False)
    width: int
    height: int
    format: str

    @property
    def suffix(self):
        return _SUFFIX[self.format]


def _read_source(source):
    if isinstance(source, bytes):
        return source
    path = Path(source)
    if not path.is_file():
        raise ValueError('请选择图片文件')
    with path.open('rb') as stream:
        return stream.read(MAX_IMAGE_BYTES + 1)


def _check_size(width, height):
    if not (0 < width <= MAX_IMAGE_SIDE and 0 < height <= MAX_IMAGE_SIDE
            and width * height <= MAX_IMAGE_PIXELS):
        raise ValueError('图片最长边限 10000 像素，且总像素不能超过 3200 万')


def _webp_preflight(data):
    # Unlike PNG/JPEG, WebPAnimDecoder may allocate a canvas during open().
    # Read dimensions before calling it (RFC 9649 §§2.7,3.4; RFC 6386 §9.1).
    if data[:4] != b'RIFF' or data[8:12] != b'WEBP':
        return
    codec = data[12:16]
    if codec == b'VP8X' and len(data) >= 30:
        if data[20] & 2:
            raise ValueError('仅支持静态图片')
        _check_size(int.from_bytes(data[24:27], 'little') + 1,
                    int.from_bytes(data[27:30], 'little') + 1)
    elif codec == b'VP8L' and len(data) >= 25:
        size = int.from_bytes(data[21:25], 'little')
        _check_size((size & 0x3fff) + 1, ((size >> 14) & 0x3fff) + 1)
    elif codec == b'VP8 ' and len(data) >= 30:
        width, height = struct.unpack_from('<HH', data, 26)
        _check_size(width & 0x3fff, height & 0x3fff)
    else:
        raise ValueError('WebP 文件头无效')


def _picture(data):
    """Decode only static allowed formats. Never trust a filename from a peer."""
    if not 0 < len(data) <= MAX_IMAGE_BYTES:
        raise ValueError('图片为空或超过 16 MiB')
    _webp_preflight(data)
    with _DECODERS:
        try:
            with Image.open(io.BytesIO(data), formats=tuple(_SUFFIX)) as probe:
                kind = probe.format
                width, height = probe.size
                if kind not in _SUFFIX:
                    raise ValueError('仅支持 PNG、JPEG、WebP')
                _check_size(width, height)
                if getattr(probe, 'n_frames', 1) != 1 or getattr(probe, 'is_animated', False):
                    raise ValueError('仅支持静态图片')
                probe.verify()
            with Image.open(io.BytesIO(data), formats=(kind,)) as source:
                source.load()
                # Reduce before EXIF/colour conversion so full-size RGBA copies
                # are not retained alongside every open conversation.
                source.thumbnail((240, 240), Image.Resampling.LANCZOS)
                thumb = ImageOps.exif_transpose(source).convert('RGBA')
                thumb.thumbnail((240, 180), Image.Resampling.LANCZOS)
                thumb.info.clear()
                preview = io.BytesIO()
                thumb.save(preview, format='PNG')
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError('无法解码图片，请使用完整的静态 PNG、JPEG 或 WebP') from exc
    return ChatImage(data, preview.getvalue(), width, height, kind)


@dataclass(slots=True)
class _Upload:
    image: ChatImage
    digest: bytes
    token: bytes = field(default_factory=lambda: secrets.token_bytes(8))
    sent: int = 0
    packet: bytes = b''
    last: float = field(default_factory=time.monotonic)


@dataclass(slots=True)
class _Download:
    token: bytes
    total: int
    digest: bytes
    packet: bytes
    data: bytearray = field(default_factory=bytearray)
    last: float = field(default_factory=time.monotonic)


class ImageExchange:
    """Session-worker only. One outstanding chunk per direction avoids blocked
    bulk writes when both peers send images. Text can pass between chunks.
    Only the final ACK confirms validation of the complete original image.
    """

    def __init__(self, channel, emit):
        self.channel = channel
        self.emit = emit
        self.upload = None
        self.download = None

    def start(self, request):
        try:
            data = _read_source(request.source)
            image = _picture(data)
            blocks = (len(data) + _CHUNK - 1) // _CHUNK
            records = self.channel.records
            if len(data) + blocks * _BLOCK.size > records.remaining_bytes:
                raise ValueError('本次会话剩余加密额度不足，请重新建立会话后再发图片')
        except (OSError, ValueError) as exc:
            self.emit('image_error', outgoing=True, message=f'图片未发送：{exc}')
            return
        self.upload = _Upload(image, hashlib.sha256(data).digest())
        self._progress(True, 0, len(data))
        self._send_next()

    def _send_next(self):
        item = self.upload
        data = item.image.data
        chunk = data[item.sent:item.sent + _CHUNK]
        frame = _BLOCK.pack(_DATA, item.token, item.sent, len(data), item.digest) + chunk
        packet = self.channel.send_binary(frame)
        if not item.sent:
            item.packet = packet
        item.sent += len(chunk)
        item.last = time.monotonic()

    def _progress(self, outgoing, current, total):
        if current == 0 or current == total or (
                current * 20 // total != (current - _CHUNK) * 20 // total):
            self.emit('image_progress', outgoing=outgoing, current=current, total=total)

    def receive(self, frame, packet):
        if frame[0] == _DATA and len(frame) > _BLOCK.size:
            self._receive_block(frame, packet)
        elif frame[0] in (_ACK, _REJECT, _BUSY) and len(frame) == _REPLY.size:
            self._receive_reply(*_REPLY.unpack(frame))
        else:
            raise ProtocolError('图片报文类型或长度无效')

    def _receive_reply(self, status, token, offset):
        item = self.upload
        if item is None or item.token != token:
            return  # Late ACK for an expired transfer.
        if status in (_REJECT, _BUSY):
            self.upload = None
            message = ('对端正在处理其他图片，请稍后重试' if status == _BUSY
                       else '对端未通过图片完整性或格式检查')
            self.emit('image_error', outgoing=True, message=message)
            return
        if offset != item.sent:
            raise ProtocolError('图片确认偏移量无效')
        total = len(item.image.data)
        self._progress(True, offset, total)
        if offset < total:
            self._send_next()
        else:
            self.upload = None
            self.emit('message', outgoing=True, image=item.image, packet=item.packet)

    def _receive_block(self, frame, packet):
        _, token, offset, total, digest = _BLOCK.unpack_from(frame)
        size = len(frame) - _BLOCK.size
        if not 0 <= offset < total <= MAX_IMAGE_BYTES or size != min(_CHUNK, total - offset):
            raise ProtocolError('图片总长度或分块长度无效')
        if not offset and self.download is None:
            self.download = _Download(token, total, digest, packet)
            self._progress(False, 0, total)
        item = self.download
        if item is None or item.token != token:
            self.channel.send_binary(_REPLY.pack(_REJECT, token, 0))
            return
        if item.total != total or len(item.data) != offset or item.digest != digest:
            raise ProtocolError('图片分块标识或顺序无效')
        item.data.extend(frame[_BLOCK.size:])
        item.last = time.monotonic()
        current = len(item.data)
        if current < total:
            self.channel.send_binary(_REPLY.pack(_ACK, token, current))
            self._progress(False, current, total)
            return

        self.download = None
        try:
            if hashlib.sha256(item.data).digest() != digest:
                raise ValueError('图片摘要不匹配')
            data = bytes(item.data)
            item.data.clear()
            image = _picture(data)
        except ValueError as exc:
            self.channel.send_binary(_REPLY.pack(_REJECT, token, current))
            self.emit('image_error', outgoing=False, message=f'收到的图片未通过检查：{exc}')
            return
        # Never acknowledge a picture the recipient could not queue. A busy
        # UI must not block the socket worker or other sessions during shutdown.
        accepted = self.emit('message', outgoing=False, image=image, packet=item.packet)
        if accepted is False:
            self.channel.send_binary(_REPLY.pack(_BUSY, token, current))
            return
        self.channel.send_binary(_REPLY.pack(_ACK, token, current))
        self._progress(False, current, total)

    def expire(self):
        now = time.monotonic()
        if self.upload and now - self.upload.last > _TIMEOUT:
            self.upload = None
            self.emit('image_error', outgoing=True, message='等待图片接收确认超时')
        if self.download and now - self.download.last > _TIMEOUT:
            self.download = None
            self.emit('image_error', outgoing=False, message='图片接收超时，已丢弃不完整数据')
