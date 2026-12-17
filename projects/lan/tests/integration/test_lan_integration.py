import multiprocessing
import queue
import socket
import time
import unittest
from unittest.mock import patch

from lc01_lan.application.chat_session import Session
from lc01_lan.config import Settings
from lc01_lan.device.crypto_backend import SoftwareEndpoint
from lc01_lan.transport.framing import ProtocolError
from lc01_lan.transport.lan_service import LanService, Peer


def start_endpoint(role, configuration, commands, observations):
    events = queue.Queue()
    emit = lambda kind, **data: events.put((kind, data))
    settings = Settings(name=role, software=configuration != 'incompatible',
                        port='COM1' if configuration == 'incompatible' else '')
    with socket.socket() as listener:
        if role == 'receiver':
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(8)
            observations.put(('port', listener.getsockname()[1]))
            incoming, _ = listener.accept()
            session = Session(settings, emit, incoming=incoming)
        else:
            port = commands.get(timeout=8)
            session = Session(settings, emit, peer=Peer('receiver', ('127.0.0.1',), port))
        try:
            session.send('too early')
        except ProtocolError:
            observations.put(('blocked-before', role))
        if configuration == 'wrong-signature':
            patcher = patch.object(SoftwareEndpoint, 'sign', return_value=bytes(64))
            patcher.start()
        else:
            patcher = None
        session.start()
        try:
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                try:
                    kind, data = events.get(timeout=0.02)
                except queue.Empty:
                    try:
                        text = commands.get_nowait()
                    except queue.Empty:
                        continue
                    if text is None:
                        break
                    session.send(text)
                    continue
                if kind == 'invite':
                    session.choose(kind, configuration != 'decline')
                elif kind == 'fingerprint':
                    observations.put((kind, role, data['value']))
                    session.choose(kind, configuration != 'reject-fingerprint')
                elif kind == 'ready':
                    observations.put((kind, role, data['cipher']))
                elif kind == 'message':
                    observations.put((kind, role, data['outgoing'], data['text'], data['packet']))
                elif kind == 'ended':
                    observations.put((kind, role, data['failed'], data['reason']))
                    try:
                        session.send('session ended')
                    except ProtocolError:
                        observations.put(('blocked-after', role))
                    break
        finally:
            session.close()
            session.worker.join(3)
            if patcher:
                patcher.stop()


class LanTests(unittest.TestCase):
    def pair(self, configuration):
        context = multiprocessing.get_context('spawn')
        observations, incoming_commands, outgoing_commands = (context.Queue() for _ in range(3))
        receiver = context.Process(target=start_endpoint,
                                   args=('receiver', configuration, incoming_commands, observations))
        caller = context.Process(target=start_endpoint,
                                 args=('caller', 'normal', outgoing_commands, observations))
        receiver.start()
        try:
            kind, port = observations.get(timeout=8)
            self.assertEqual(kind, 'port')
            caller.start()
            outgoing_commands.put(port)
        except Exception:
            receiver.terminate()
            receiver.join()
            raise
        self.addCleanup(self.stop_pair, (receiver, caller), (incoming_commands, outgoing_commands))
        return observations, incoming_commands, outgoing_commands

    @staticmethod
    def stop_pair(processes, commands):
        for command in commands:
            command.put(None)
        for process in processes:
            process.join(4)
            if process.is_alive():
                process.terminate()
                process.join(4)

    def test_two_independent_processes_exchange_verified_ciphertexts(self):
        observations, incoming, outgoing = self.pair('normal')
        opening = [observations.get(timeout=8) for _ in range(6)]
        self.assertEqual(sum(event[0] == 'blocked-before' for event in opening), 2)
        fingerprint = [data for kind, _, *data in opening if kind == 'fingerprint']
        self.assertEqual(len(fingerprint), 2)
        self.assertEqual(fingerprint[0], fingerprint[1])
        ciphers = [data for kind, _, *data in opening if kind == 'ready']
        self.assertEqual(len(ciphers), 2)
        self.assertEqual(ciphers[0], ciphers[1])
        outgoing.put('你好，B' * 200)
        incoming.put('你好，A')
        messages = [observations.get(timeout=8) for _ in range(4)]
        for text in ('你好，B' * 200, '你好，A'):
            local, remote = sorted((event for event in messages if event[3] == text),
                                   key=lambda event: event[2], reverse=True)
            self.assertTrue(local[2])
            self.assertFalse(remote[2])
            self.assertEqual(local[4], remote[4])
            self.assertEqual(local[4][:3], b'\x17\x03\x03')
            self.assertNotIn(text.encode(), local[4])

    def assert_rejected(self, configuration):
        observations, _, _ = self.pair(configuration)
        observed = []
        while sum(event[0] == 'blocked-after' for event in observed) < 2:
            observed.append(observations.get(timeout=8))
        self.assertFalse(any(event[0] in ('ready', 'message') for event in observed))
        failed = [event for event in observed if event[0] == 'ended' and event[2]]
        self.assertEqual({event[1] for event in failed}, {'receiver', 'caller'})

    def test_invitation_decline_keeps_sending_disabled(self):
        self.assert_rejected('decline')

    def test_fingerprint_rejection_keeps_sending_disabled(self):
        self.assert_rejected('reject-fingerprint')

    def test_wrong_signature_keeps_sending_disabled(self):
        self.assert_rejected('wrong-signature')

    def test_incompatible_suite_closes_before_hardware_is_opened(self):
        self.assert_rejected('incompatible')

    def test_mdns_advertises_and_resolves_the_tcp_endpoint(self):
        observations = queue.Queue()
        def emit(kind, **data):
            if kind == 'peer':
                observations.put(data)
            elif kind == 'incoming':
                data['connection'].close()
        browser = LanService('Discovery A', 'software', emit, ('127.0.0.1',))
        self.addCleanup(browser.close)
        peer = LanService('Discovery B', 'software', lambda *_args, **_data: None, ('127.0.0.1',))
        self.addCleanup(peer.close)
        discovered = observations.get(timeout=7)
        self.assertEqual(discovered['peer'], Peer('Discovery B', ('127.0.0.1',), peer.port, 'software'))
        peer.close()
        removed = observations.get(timeout=7)
        self.assertEqual(removed, {'key': discovered['key'], 'peer': None})


if __name__ == '__main__':
    unittest.main()
