"""Real Tk behavior for the redesigned chat and image workflow."""
import contextlib
import gc
import hashlib
import io
import json
import time
import tkinter as tk
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from PIL import Image

from lc01_demo.ui.main_window import DemoApp
from lc01_demo.media.images import validate_image


def png_bytes(size=(48, 32)):
    stream = io.BytesIO()
    Image.new('RGB', size, (20, 110, 155)).save(stream, format='PNG')
    return stream.getvalue()


class GuiCommunicationTests(unittest.TestCase):
    def setUp(self):
        gc.collect()
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = tk.Tk()
        self.root.withdraw()
        self.app = DemoApp(self.root, simulate=True)
        self.panel = self.app.communication_panel
        self.addCleanup(self.cleanup_gui)

    def cleanup_gui(self):
        self.app.close()
        deadline = time.monotonic() + 20
        while not self.app.destroyed:
            self.root.update()
            if time.monotonic() > deadline:
                self.fail('GUI failed to wait for both workers')
            time.sleep(.003)
        self.panel = self.app = self.root = None
        gc.collect()

    def idle(self):
        deadline = time.monotonic() + 20
        while self.app.busy or self.panel.busy:
            self.root.update()
            if time.monotonic() > deadline:
                self.fail('GUI worker timeout')
            time.sleep(.003)
        self.root.update()

    def start(self):
        self.app.select_mode('communication')
        self.panel.connect()
        self.idle()
        self.assertIsNotNone(self.panel.session, self.panel.status_var.get())
        self.assertTrue(self.panel.session.ready, self.panel.status_var.get())
        return self.panel.session

    def send_text(self, role, value):
        self.panel.select_sender(role)
        self.panel.message_input.delete('1.0', 'end')
        self.panel.message_input.insert('1.0', value)
        self.panel.send_current()
        self.idle()

    def test_chat_layout_fixed_modes_no_version_and_no_fault_ui(self):
        self.assertNotIn('v3', self.root.title().lower())
        self.assertEqual(self.app.simulate_check.indicator.cget('text'), '✓')
        self.assertEqual(self.app.pause_transfer_check.indicator.cget('text'), '')
        self.app.pause_transfer_var.set(True)
        self.root.update()
        self.assertEqual(self.app.pause_transfer_check.indicator.cget('text'), '✓')
        inactive = self.app.communication_mode_button.cget('background')
        self.app.select_mode('communication')
        self.root.update()
        self.assertEqual(self.panel.chat_canvas.master.grid_info()['row'], 1)
        self.assertEqual(self.panel.composer_frame.grid_info()['row'], 3)
        self.assertNotIn('fault_var', vars(self.panel))
        self.assertNotIn('replay', self.panel.buttons)
        self.assertNotIn('enroll', self.panel.buttons)
        self.assertFalse(hasattr(self.panel, 'identity_path_var'))
        self.assertIs(self.panel.master, self.app.communication_page)
        self.root.geometry('1320x900')
        self.root.update()
        initial = (self.root.winfo_width(), self.root.winfo_height(),
                   self.app.demo_mode_button.winfo_width(), self.app.demo_mode_button.winfo_height())
        self.app.select_mode('communication')
        self.root.update()
        self.assertEqual(initial, (self.root.winfo_width(), self.root.winfo_height(),
                                   self.app.demo_mode_button.winfo_width(),
                                   self.app.demo_mode_button.winfo_height()))
        self.assertNotEqual(self.app.communication_mode_button.cget('background'), inactive)
        self.assertEqual(str(self.app.communication_page.winfo_manager()), 'grid')

    def test_communication_ports_refresh_and_select_independently(self):
        ports = [
            SimpleNamespace(device='COM7', vid=0x1A86, pid=0x55D4, serial_number='board-a'),
            SimpleNamespace(device='COM8', vid=0x1A86, pid=0x55D4, serial_number='board-b'),
            SimpleNamespace(device='COM30'),
        ]
        self.app.port1_var.set('COM1')
        self.app.port2_var.set('COM2')
        with patch('serial.tools.list_ports.comports', return_value=ports):
            found = self.panel.refresh_ports()
        self.assertCountEqual(found, ['COM7', 'COM8', 'COM30'])
        self.assertCountEqual(tuple(self.panel.port1_combo.cget('values')), ('COM7', 'COM8', 'COM30'))
        self.assertEqual((self.panel.port1_var.get(), self.panel.port2_var.get()),
                         ('COM7', 'COM8'))
        self.assertEqual((self.app.port1_var.get(), self.app.port2_var.get()), ('COM1', 'COM2'))
        self.panel.port1_var.set('COM30')
        ports[0].device = 'COM11'
        ports[1].device = 'COM12'
        with patch('serial.tools.list_ports.comports', return_value=ports):
            self.panel.refresh_ports()
        self.assertEqual((self.panel.port1_var.get(), self.panel.port2_var.get()), ('COM30', 'COM12'))

    def test_hardware_mode_auto_fills_ports_without_refresh_click(self):
        self.app.simulate_var.set(False)
        ports = [
            SimpleNamespace(device='COM7', vid=0x1A86, pid=0x55D4, serial_number='board-a'),
            SimpleNamespace(device='COM8', vid=0x1A86, pid=0x55D4, serial_number='board-b'),
        ]
        with patch('serial.tools.list_ports.comports', return_value=ports):
            self.root.update()
        self.assertEqual((self.app.port1_var.get(), self.app.port2_var.get()), ('COM7', 'COM8'))

    def test_both_modes_accept_a_single_reset_duration(self):
        for page in (self.app, self.panel):
            self.assertEqual(page._config().reset_timing.high_ms, 20)
            page.reset_ms_var.set('29')
            self.assertEqual(page._config().reset_timing.high_ms, 29)
            page.reset_ms_var.set('0')
            with self.assertRaisesRegex(ValueError, '复位持续时间'):
                page._config()

    def test_connection_settings_align_each_label_and_value_at_narrow_width(self):
        self.app.select_mode('communication')
        self.root.geometry('1120x780')
        self.root.deiconify()
        self.root.update()
        self.panel.set_sidebar_width(280)
        self.root.update()

        fields = self.panel.signature_combo.master
        labels = [fields.grid_slaves(row=row, column=0)[0] for row in range(8)]
        values = [fields.grid_slaves(row=row, column=1)[0] for row in range(8)]
        self.assertEqual([label.cget('text') for label in labels], [
            '签名算法', '封装算法', '对称加密算法', '芯片1串口', '芯片2串口',
            '波特率', '命令超时（秒）', '复位持续时间（ms）',
        ])
        self.assertEqual(values[2].winfo_class(), 'TCombobox')
        self.assertEqual(values[2].get(), 'AES-256-GCM')
        self.assertEqual(tuple(values[2].cget('values')), ('AES-128-GCM', 'AES-256-GCM', 'ChaCha20-Poly1305'))
        self.assertEqual(len({label.winfo_x() for label in labels}), 1)
        self.assertEqual(len({(value.winfo_x(), value.winfo_width()) for value in values}), 1)
        self.assertGreaterEqual(values[2].winfo_width(), values[2].winfo_reqwidth())
        self.assertGreater(self.panel.side_notebook.winfo_height(), 100)

    def test_cipher_selection_applies_to_chat_keys_and_rekey(self):
        self.panel.cipher_combo.set('ChaCha20-Poly1305')
        session = self.start()
        self.assertTrue(self.panel.cipher_combo.instate(['disabled']))
        self.assertEqual(session.epochs[0]['public_data']['symmetric_algorithm'], 'ChaCha20-Poly1305')
        self.send_text('A', 'ChaCha20 消息')
        self.assertEqual(self.panel.chat_records[-1]['received_text'], 'ChaCha20 消息')
        self.assertIn('ChaCha20-Poly1305', self.panel.key_text.get('1.0', 'end-1c'))
        self.panel.copy_keys()
        self.assertIn('ChaCha20-Poly1305', self.panel.clipboard_get())
        self.panel.rekey()
        self.idle()
        self.assertEqual(session.epochs[1]['public_data']['symmetric_algorithm'], 'ChaCha20-Poly1305')

    def test_sidebar_resizes_hides_packet_details_and_clear_chat(self):
        session = self.start()
        self.root.geometry('1320x900+2400+1600')
        self.root.deiconify()
        self.root.update()
        self.panel.set_sidebar_width(410)
        self.root.update()
        self.assertGreaterEqual(self.panel.side_frame.winfo_width(), 400)
        self.assertLessEqual(self.panel.side_frame.winfo_width(), 420)
        for key in ('ports', 'connect', 'disconnect', 'rekey', 'export'):
            self.assertGreaterEqual(self.panel.buttons[key].winfo_width() + 1,
                                    self.panel.buttons[key].winfo_reqwidth())
        self.root.geometry('1120x780+2400+1600')
        self.panel.set_sidebar_width(280)
        self.root.update()
        for key in ('ports', 'connect', 'disconnect', 'rekey', 'export'):
            self.assertGreaterEqual(self.panel.buttons[key].winfo_width() + 1,
                                    self.panel.buttons[key].winfo_reqwidth())
        self.send_text('A', 'packet details')
        packet = self.panel.chat_records[-1]
        self.panel._show_packet(packet)
        self.root.update()
        details = self.panel.packet_text.get('1.0', 'end-1c')
        self.assertIn('Nonce:', details)
        self.assertIn('原始报文:', details)
        self.assertEqual(self.panel.side_notebook.select(), str(self.panel.packet_tab))
        records_before = len(session.exchange.history)
        self.assertFalse(self.panel.toggle_sidebar())
        self.root.update()
        self.assertFalse(self.panel.sidebar_visible)
        self.assertEqual(self.panel.sidebar_toggle_button.cget('text'), '显示侧栏')
        self.assertTrue(self.panel.toggle_sidebar())
        self.root.update()
        self.assertEqual(self.panel.sidebar_toggle_button.cget('text'), '隐藏侧栏')
        self.panel.clear_chat()
        self.assertEqual(self.panel.chat_records, [])
        self.assertEqual(self.panel.image_messages, [])
        self.assertEqual(self.panel.packet_text.get('1.0', 'end-1c'), '')
        self.assertEqual(len(session.exchange.history), records_before)
        self.assertIn('仍保留', self.panel.status_var.get())

    def test_one_click_chip1_signs_chip2_verifies_and_key_panel_reveals(self):
        session = self.start()
        epoch = session.epochs[0]
        self.assertTrue(epoch['session_signing_verified'])
        self.assertEqual([(p['signer'], p['verifier']) for p in epoch['proofs']],
                         [('A', 'B')])
        handshake = self.panel.handshake_text.get('1.0', 'end-1c')
        self.assertIn('KEM 建立共享秘密', handshake)
        self.assertIn('CertificateVerify', handshake)
        self.assertIn('B→A  Finished', handshake)
        self.assertIn('派生应用流量密钥', handshake)
        self.assertIsNotNone(self.panel.key_data)
        masked = self.panel.key_text.get('1.0', 'end-1c')
        self.assertNotIn(self.panel.key_data['k_a_hex'], masked)
        self.assertIn(self.panel.key_data['k_a_fingerprint'], masked)
        self.assertIn('派生流量密钥 · AES-256-GCM', masked)
        self.assertIn('芯片共享秘密（KEM）', masked)
        for direction, label in (('a_to_b', 'A→B'), ('b_to_a', 'B→A')):
            key = self.panel.key_data[f'{direction}_key_hex']
            fingerprint = hashlib.sha256(bytes.fromhex(key)).hexdigest().upper()
            self.assertIn(f'{label} 流量密钥', masked)
            self.assertIn(f'SHA-256 指纹 {fingerprint}', masked)
            self.assertNotIn(key, masked)
        self.panel.key_reveal_var.set(True)
        self.root.update()
        self.assertEqual(self.panel.key_reveal_check.indicator.cget('text'), '✓')
        self.panel._render_key_panel()
        revealed = self.panel.key_text.get('1.0', 'end-1c')
        for name in ('k_a_hex', 'k_b_hex', 'a_to_b_aes_hex', 'b_to_a_aes_hex'):
            self.assertIn(self.panel.key_data[name], revealed)
        self.panel.copy_keys()
        self.assertIn(self.panel.key_data['k_a_hex'], self.panel.clipboard_get())
        self.assertNotIn(self.panel.key_data['k_a_hex'], str(session.snapshot()))

    def test_text_chat_uses_single_timeline_and_bottom_send_box(self):
        self.start()
        self.send_text('A', '你好，聊天界面')
        self.send_text('B', '收到，这是回复')
        self.assertEqual([item['sender'] for item in self.panel.chat_records], ['A', 'B'])
        self.assertEqual([item['received_text'] for item in self.panel.chat_records],
                         ['你好，聊天界面', '收到，这是回复'])
        self.assertEqual(self.panel.message_input.get('1.0', 'end-1c'), '')

    def test_image_file_send_receive_preview_and_download(self):
        self.start()
        data = png_bytes()
        source = Path(self.temporary.name) / 'source.png'
        source.write_bytes(data)
        self.assertTrue(self.panel.attach_image_path(source))
        self.assertIsNotNone(self.panel.attachment)
        self.panel.send_current(); self.idle()
        self.assertEqual(len(self.panel.image_messages), 1)
        message = self.panel.image_messages[0]
        saved = Path(message['image_path'])
        self.assertTrue(saved.is_file())
        self.assertEqual(hashlib.sha256(saved.read_bytes()).hexdigest(), message['sha256'])
        self.assertIsNone(self.panel.attachment)
        self.panel._show_packet(message)
        self.root.update()
        choices = tuple(self.panel.packet_selector.cget('values'))
        chunk_choices = [choice for choice in choices if choice.startswith('数据块 ')]
        self.assertTrue(chunk_choices)
        self.panel.packet_choice_var.set(chunk_choices[0])
        self.panel._packet_choice_changed()
        details = self.panel.packet_text.get('1.0', 'end-1c')
        self.assertIn('Nonce:', details)
        self.assertIn('密文:', details)
        self.assertIn('原始报文:', details)
        self.assertIn('实际交付:', details)
        target = Path(self.temporary.name) / 'downloaded.png'
        with patch('lc01_demo.ui.chat_panel.filedialog.asksaveasfilename', return_value=str(target)):
            self.assertTrue(self.panel.download_image(saved, 'downloaded.png'))
        self.assertEqual(target.read_bytes(), data)
        viewer = self.panel.view_image(saved)
        self.assertIsInstance(viewer, tk.Toplevel)
        self.panel._close_view(viewer)

    def test_handshake_progress_renders_ordered_system_lines(self):
        self.start()
        deadline = time.monotonic() + 5
        while self.panel._progress_after_id is not None:
            self.root.update()
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.005)
        row = self.panel._progress_row
        labels = row.winfo_children()
        self.assertTrue(all(label.pack_info()['anchor'] == 'center' for label in labels))
        self.assertTrue(all(label.cget('background') == self.panel.chat_canvas.cget('background')
                            and int(label.cget('borderwidth')) == 0 for label in labels))
        lines = [label.cget('text') for label in labels]
        self.assertEqual([line.split(' · ')[0] for line in lines], [
            '初始化逻辑端点 A / B', 'KEM 密钥建立', '握手消息保护', '握手完整性确认',
            '双向 Finished 验证通过', '握手完成',
        ])
        self.assertEqual(self.panel.chat_records, [])

    def test_message_packet_actions_use_one_compact_row_and_share_the_evidence(self):
        self.start()
        self.send_text('A', '报文验证')
        row = self.panel.chat_inner.winfo_children()[-1]
        actions = row.winfo_children()[0].winfo_children()[-1]
        buttons = actions.winfo_children()
        self.assertEqual([button.cget('text') for button in buttons], ['显示报文', '复制报文', '导出报文'])
        self.assertEqual([button.pack_info()['side'] for button in buttons], ['left'] * 3)
        self.assertEqual(len({(button.cget('font'), button.cget('relief'), button.winfo_reqheight())
                              for button in buttons}), 1)
        buttons[0].invoke()
        self.assertEqual(self.panel.side_notebook.select(), str(self.panel.packet_tab))
        with patch.object(self.panel, 'clipboard_clear'), patch.object(self.panel, 'clipboard_append') as copied:
            buttons[1].invoke()
        evidence = json.loads(copied.call_args.args[0])
        self.assertEqual(evidence['packets'][0]['packet_hex'], self.panel.chat_records[-1]['delivered_packet_hex'])
        target = Path(self.temporary.name) / 'packet.json'
        with patch('lc01_demo.ui.chat_panel.filedialog.asksaveasfilename', return_value=str(target)):
            buttons[2].invoke()
        self.assertEqual(json.loads(target.read_text(encoding='utf-8')), evidence)

    def test_ctrl_v_pastes_validated_image_into_composer(self):
        self.start()
        data = png_bytes((60, 40))
        metadata = validate_image(data, 'clipboard.png')
        with patch('lc01_demo.ui.chat_panel.read_clipboard_image', return_value=(data, metadata)):
            result = self.panel._paste_event()
        self.assertEqual(result, 'break')
        self.assertIsNotNone(self.panel.attachment)
        self.assertEqual(self.panel.attachment[0], data)
        self.assertEqual(str(self.panel.attachment_frame.winfo_manager()), 'grid')

    def test_image_send_in_both_directions_survives_rekey_chat_history(self):
        self.start()
        for role in ('A', 'B'):
            source = Path(self.temporary.name) / f'{role}.png'
            source.write_bytes(png_bytes((30 + ord(role), 24)))
            self.panel.select_sender(role)
            self.assertTrue(self.panel.attach_image_path(source))
            self.panel.send_current(); self.idle()
        self.assertEqual(len(self.panel.image_messages), 2)
        old_key = self.panel.key_data['session_id_hex']
        old_paths = [Path(item['image_path']) for item in self.panel.image_messages]
        self.panel.rekey(); self.idle()
        self.assertNotEqual(old_key, self.panel.key_data['session_id_hex'])
        self.assertEqual(len(self.panel.image_messages), 2)
        self.assertTrue(all(path.is_file() for path in old_paths))

    def test_tab_switch_releases_sessions_and_close_waits_for_worker(self):
        self.app.start_run(); self.idle()
        demo = self.app.session
        self.app.select_mode('communication'); self.idle()
        self.assertIsNone(self.app.session)
        self.assertTrue(demo._closed)
        session = self.start()
        entered, release = threading.Event(), threading.Event()
        seen = []
        original = session.rekey
        def slow_rekey():
            seen.append(threading.get_ident())
            entered.set(); release.wait(5)
            return original()
        with patch.object(session, 'rekey', side_effect=slow_rekey) as rekey:
            self.panel.rekey()
            self.assertTrue(entered.wait(2))
            worker = self.panel.worker
            self.app.select_mode('demo')
            self.app.start_run()
            self.assertFalse(self.app.busy)
            self.app.close(); self.root.update()
            self.assertFalse(self.app.destroyed)
            release.set()
            deadline = time.monotonic() + 20
            while not self.app.destroyed:
                self.root.update()
                if time.monotonic() > deadline:
                    self.fail('close did not finish')
                time.sleep(.003)
            self.assertEqual(rekey.call_count, 1)
            self.assertNotEqual(seen, [threading.get_ident()])
            self.assertFalse(worker.is_alive())
            self.assertTrue(session.closed)
            self.assertTrue(self.panel.shutdown_complete)
            self.assertIsNone(self.panel._poll_id)
            self.assertIsNone(self.app._poll_id)

    def test_manual_text_image_and_standalone_verification_window(self):
        self.start()
        self.panel.manual_receive_var.set(True)
        self.send_text('A', '手动文本')
        pending = self.panel.chat_records[-1]
        self.assertTrue(pending['pending'])
        self.assertIsNone(pending['received_text'])
        row = next(w for w in self.panel.chat_inner.winfo_children() if hasattr(w, 'decrypt_button'))
        row.decrypt_button.invoke(); self.idle()
        self.assertEqual(self.panel.chat_records[-1]['received_text'], '手动文本')
        data = png_bytes(); source = Path(self.temporary.name)/'manual.png'; source.write_bytes(data)
        self.panel.attach_image_path(source); self.panel.send_current(); self.idle()
        self.assertEqual(self.panel.image_messages, [])
        row = next(w for w in self.panel.chat_inner.winfo_children() if hasattr(w, 'decrypt_button'))
        actions = row.winfo_children()[-2]
        actions.winfo_children()[0].invoke()
        self.assertTrue(self.panel.packet_choice_var.get().startswith('加密记录'))
        self.assertIn(self.panel.chat_records[-1]['verification']['packets'][0]['packet_hex'],
                      self.panel.current_packet)
        row.decrypt_button.invoke(); self.idle()
        self.assertEqual(Path(self.panel.image_messages[-1]['image_path']).read_bytes(), data)
        from lc01_demo.ui.verification_window import VerificationWindow
        from lc01_demo.crypto.verification import bundle_from_record
        window = VerificationWindow(self.root)
        window.key.insert(0, self.panel.key_data['a_to_b_aes_hex'])
        window.evidence.insert('1.0', json.dumps(bundle_from_record(self.panel.image_messages[-1])))
        window.decrypt()
        def wait_for_verification():
            deadline = time.monotonic() + 20
            while window.future is not None:
                self.root.update()
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.003)
        pending = window.future
        window.decrypt()
        self.assertIs(window.future, pending)
        wait_for_verification()
        self.assertEqual(window.result['data'], data)
        window.key.delete(0, 'end'); window.key.insert(0, '00'*32); window.decrypt()
        wait_for_verification()
        self.assertIsNone(window.result)
        window.destroy()


if __name__ == '__main__':
    unittest.main()
