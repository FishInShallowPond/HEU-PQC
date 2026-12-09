import copy
import unittest
from unittest.mock import patch
from lc01_demo.crypto.records import TextExchange, SecureEndpoint
from lc01_demo.crypto.verification import bundle_from_record, verify_bundle

class VerificationTests(unittest.TestCase):
    def channel(self):
        c = TextExchange(b'a'*32, b'a'*32, b'h'*32, b'h'*32)
        self.addCleanup(c.close)
        return c

    def test_manual_text_performs_no_decryption_until_click_and_supports_independent_order(self):
        c = self.channel(); c.manual_receive = True
        with patch.object(SecureEndpoint, 'decrypt', side_effect=AssertionError('early decrypt')):
            first = c.send('A', '第一条')
            second = c.send('A', '第二条')
            other = c.send('B', '回复')
        self.assertTrue(first['pending']); self.assertIsNone(first['received_text'])
        self.assertEqual(c.decrypt_pending(second['pending_id'])['received_text'], '第二条')
        self.assertEqual(c.decrypt_pending(first['pending_id'])['received_text'], '第一条')
        self.assertEqual(c.decrypt_pending(other['pending_id'])['received_text'], '回复')
        with self.assertRaises(KeyError): c.decrypt_pending(first['pending_id'])
        c.manual_receive = False
        self.assertTrue(c.send('A', '继续')['ok'])

    def test_manual_multiblock_file_and_offline_recovery(self):
        c = self.channel(); c.manual_receive = True
        data = bytes(range(256))*500
        with patch.object(SecureEndpoint, 'decrypt', side_effect=AssertionError('early decrypt')):
            record = c.send_file('B', 'photo.png', 'image/png', data)
        self.assertFalse(c._payloads)
        bundle = bundle_from_record(record)
        key = c.key_material()['b_to_a_aes_hex']
        self.assertEqual(verify_bundle(bundle, key)['data'], data)
        self.assertEqual(verify_bundle(bundle, key)['data'], data)
        result = c.decrypt_pending(record['pending_id'])
        self.assertEqual(c.payload(result['payload_id']), data)

    def test_auto_text_and_file_evidence(self):
        c = self.channel()
        text = c.send('A', '离线验证')
        file = c.send_file('A', 'image.png', 'image/png', b'original bytes')
        key = c.key_material()['a_to_b_aes_hex']
        self.assertEqual(verify_bundle(bundle_from_record(text), key)['text'], '离线验证')
        self.assertEqual(verify_bundle(bundle_from_record(file), key)['data'], b'original bytes')

    def test_wrong_key_tag_and_missing_file_block_fail(self):
        c = self.channel(); c.manual_receive = True
        r = c.send_file('A', 'x.png', 'image/png', b'x'*100000)
        bundle = bundle_from_record(r); key = c.key_material()['a_to_b_aes_hex']
        with self.assertRaises(Exception): verify_bundle(bundle, '00'*32)
        broken = copy.deepcopy(bundle); broken['packets'].pop(1)
        with self.assertRaises(Exception): verify_bundle(broken, key)
        broken = copy.deepcopy(bundle); p = broken['packets'][-1]['packet_hex']
        broken['packets'][-1]['packet_hex'] = p[:-2]+('01' if p[-2:] != '01' else '02')
        with self.assertRaises(Exception): verify_bundle(broken, key)

    def test_pending_tamper_is_rejected_on_actual_decryption(self):
        c = self.channel(); c.manual_receive = True
        r = c.send('A', 'must fail', fault='tag')
        self.assertTrue(r['pending'])
        result = c.decrypt_pending(r['pending_id'])
        self.assertFalse(result['ok']); self.assertIsNone(result['received_text']); self.assertFalse(c.ready)

    def test_close_clears_pending_keys(self):
        c = self.channel(); c.manual_receive = True
        r = c.send('A', 'pending'); endpoint = c._pending[r['pending_id']][0]
        c.close(); self.assertFalse(c._pending); self.assertTrue(endpoint.closed)
        with self.assertRaises(Exception): c.decrypt_pending(r['pending_id'])

    def test_clear_pending_releases_snapshot_and_keeps_following_sequence_valid(self):
        c = self.channel(); c.manual_receive = True
        r = c.send('A', 'discard')
        endpoint = c._pending[r['pending_id']][0]
        c.discard_pending([r['pending_id']])
        self.assertTrue(endpoint.closed); self.assertFalse(c._pending)
        c.manual_receive = False
        self.assertTrue(c.send('A', 'next')['ok'])
