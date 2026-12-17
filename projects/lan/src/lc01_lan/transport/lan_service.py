"""mDNS service discovery and the TCP listener for LAN invitations."""

from dataclasses import dataclass
import ipaddress
import secrets
import socket
import threading

import ifaddr
from zeroconf import IPVersion, ServiceBrowser, ServiceInfo, Zeroconf


SERVICE_TYPE = '_lc01-chat._tcp.local.'


@dataclass(frozen=True)
class Peer:
    name: str
    addresses: tuple[str, ...]
    port: int
    mode: str = ''


def local_addresses():
    addresses = {
        record.ip
        for adapter in ifaddr.get_adapters() for record in adapter.ips
        if record.is_IPv4 and not ipaddress.IPv4Address(record.ip).is_loopback
        and not ipaddress.IPv4Address(record.ip).is_unspecified
    }
    return tuple(sorted(addresses)) or ('127.0.0.1',)


class LanService:
    """One advertised endpoint and a browser, independent of any active conversation."""

    def __init__(self, name, mode, emit, addresses=None):
        self.emit = emit
        self.closed = threading.Event()
        instance = secrets.token_hex(8)
        self.name = instance + '.' + SERVICE_TYPE
        self.addresses = addresses or local_addresses()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.zeroconf = self.browser = self.info = None
        try:
            self.listener.bind(('', 0))
            self.listener.listen(4)
            self.listener.settimeout(0.3)
            self.zeroconf = Zeroconf(interfaces=list(self.addresses), ip_version=IPVersion.V4Only)
            self.browser = ServiceBrowser(self.zeroconf, SERVICE_TYPE, self)
            self.info = ServiceInfo(
                SERVICE_TYPE, self.name, parsed_addresses=list(self.addresses), port=self.port,
                server=f'lc01-{instance}.local.', properties={'name': name, 'mode': mode})
            self.zeroconf.register_service(self.info)
            self.worker = threading.Thread(target=self._listen, daemon=True)
            self.worker.start()
        except BaseException:
            self.close()
            raise

    @property
    def port(self):
        return self.listener.getsockname()[1]

    def add_service(self, zeroconf, service_type, name):
        self.update_service(zeroconf, service_type, name)

    def update_service(self, zeroconf, service_type, name):
        if name == self.name or self.closed.is_set():
            return
        info = zeroconf.get_service_info(service_type, name, timeout=900)
        if info is None or not info.port:
            return
        addresses = tuple(info.parsed_addresses(IPVersion.V4Only))
        if not addresses:
            return
        device_name = info.properties.get(b'name') or b''
        mode = info.properties.get(b'mode') or b''
        label = device_name.decode('utf-8', errors='replace')
        if not label or not label.isprintable() or len(label) > 64:
            return
        self.emit('peer', key=name, peer=Peer(label, addresses, info.port, mode.decode('ascii', 'replace')))

    def remove_service(self, _zeroconf, _service_type, name):
        if not self.closed.is_set():
            self.emit('peer', key=name, peer=None)

    def _listen(self):
        while not self.closed.is_set():
            try:
                connection, address = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if self.closed.is_set():
                connection.close()
                return
            self.emit('incoming', connection=connection, address=address)

    def close(self):
        if self.closed.is_set():
            return
        self.closed.set()
        self.listener.close()
        if self.browser:
            self.browser.cancel()
        if self.zeroconf:
            self.zeroconf.close()
