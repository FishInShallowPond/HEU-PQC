"""Standalone record verification window, also embeddable in the demo."""
from concurrent.futures import ThreadPoolExecutor
import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from PIL import ImageTk
from lc01_demo.crypto.verification import verify_bundle
from lc01_demo.media.images import validate_image, thumbnail

def _verify(source, path, key):
    if path:
        source = path.read_text(encoding='utf8')
    bundle = json.loads(source)
    if key.startswith('{'):
        from lc01_demo.crypto.records import HEADER
        keys = json.loads(key)
        packet = bundle['packets'][0]['packet_hex']
        direction = HEADER.unpack(bytes.fromhex(packet)[:HEADER.size])[3]
        key = keys['a_to_b_aes_hex' if direction == 0 else 'b_to_a_aes_hex']
    result = verify_bundle(bundle, key)
    image = None
    if result['kind'] == 'file':
        validate_image(result['data'], result['filename'])
        image, _ = thumbnail(result['data'], 280)
    return result, image


class VerificationWindow(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title('加密报文验证工具')
        self.geometry('820x720')
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.future = None
        self.poll_id = None
        self.file_path = None
        self.actions = []
        self.result = None
        ttk.Label(self, text='方向 AES 密钥（64位 HEX；不是芯片 K 或指纹）').pack(anchor='w', padx=12, pady=8)
        self.key = ttk.Entry(self)
        self.key.pack(fill='x', padx=12)
        ttk.Label(self, text='验证数据 JSON（文本单条 / 图片完整记录）').pack(anchor='w', padx=12, pady=8)
        self.evidence = tk.Text(self, height=12, wrap='none')
        self.evidence.pack(fill='both', expand=True, padx=12)
        actions = ttk.Frame(self); actions.pack(fill='x', padx=12, pady=8)
        for text, action in [('粘贴密钥资料', self.paste_keys), ('导入密钥资料', self.load_keys), ('导入验证文件', self.load),
                             ('认证解密', self.decrypt), ('保存恢复文件', self.save)]:
            button = ttk.Button(actions, text=text, command=action, padding=(6, 3))
            button.pack(side='left', padx=2)
            self.actions.append(button)
        self.output = tk.Text(self, height=6, wrap='word'); self.output.pack(fill='x', padx=12)
        self.preview = ttk.Label(self); self.preview.pack(pady=8)

    def paste_keys(self):
        self.key.delete(0, 'end')
        self.key.insert(0, self.clipboard_get())

    def load_keys(self):
        path = filedialog.askopenfilename(parent=self, filetypes=[('JSON', '*.json')])
        if not path: return
        try:
            data = json.loads(Path(path).read_text(encoding='utf8'))
            menu = tk.Menu(self, tearoff=False)
            for direction, field in [('A→B', 'a_to_b_aes_hex'), ('B→A', 'b_to_aes_hex')]:
                field = 'b_to_a_aes_hex' if direction == 'B→A' else field
                value = data[field]
                menu.add_command(label=direction, command=lambda v=value: (self.key.delete(0, 'end'), self.key.insert(0, v)))
            menu.tk_popup(self.winfo_rootx()+20, self.winfo_rooty()+60)
        except Exception as exc: messagebox.showerror('导入失败', str(exc), parent=self)

    def load(self):
        path = filedialog.askopenfilename(parent=self, filetypes=[('JSON', '*.json')])
        if path:
            self.file_path = Path(path)
            self.evidence.delete('1.0', 'end')
            self.evidence.insert('1.0', str(self.file_path))
            self.clear_result()

    def clear_result(self):
        self.result = None
        self.preview.configure(image='')
        self.photo = None
        self.output.delete('1.0', 'end')

    def decrypt(self):
        if self.future is not None:
            return
        self.clear_result()
        source = self.evidence.get('1.0', 'end-1c')
        path = self.file_path if source == str(self.file_path) else None
        self.future = self.pool.submit(_verify, source, path, self.key.get().strip())
        for widget in [self.key, self.evidence, *self.actions]:
            widget.configure(state='disabled')
        self.output.insert('end', '正在认证…')
        self.poll_id = self.after(15, self.finish)

    def finish(self):
        if not self.future.done():
            self.poll_id = self.after(15, self.finish)
            return
        self.poll_id = None
        self.output.delete('1.0', 'end')
        try:
            result, image = self.future.result()
            if image is None:
                self.output.insert('end', '认证通过\n' + result['text'])
            else:
                self.photo = ImageTk.PhotoImage(image, master=self)
                self.preview.configure(image=self.photo)
                self.output.insert('end', '认证及文件完整性校验通过\n' + result['filename'] + '\nSHA-256=' + result['sha256'])
            self.result = result
        except Exception as exc:
            self.output.insert('end', '认证解密失败，未交付内容：' + (str(exc) or type(exc).__name__))
        finally:
            self.future = None
            for widget in [self.key, self.evidence, *self.actions]:
                widget.configure(state='normal')

    def destroy(self):
        if self.poll_id is not None:
            self.after_cancel(self.poll_id)
            self.poll_id = None
        self.pool.shutdown(wait=False, cancel_futures=True)
        self.future = None
        self.result = None
        super().destroy()

    def save(self):
        if not self.result or self.result['kind'] != 'file': return
        path = filedialog.asksaveasfilename(parent=self, initialfile=self.result['filename'])
        if path: Path(path).write_bytes(self.result['data'])
