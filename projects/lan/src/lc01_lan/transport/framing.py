"""TCP byte-stream helpers shared by authentication and TLS text framing."""

import struct


LENGTH_PREFIX = struct.Struct('!I')


class ProtocolError(RuntimeError):
    pass


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise EOFError('对端已断开')
        result.extend(part)
    return bytes(result)
