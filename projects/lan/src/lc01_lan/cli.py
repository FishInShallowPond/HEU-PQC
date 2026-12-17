"""Launch the independent two-endpoint demonstration."""

import argparse
import socket
import ssl
import tkinter as tk
from tkinter import messagebox

from lc01_lan.config import Settings
from lc01_lan.transport.lan_service import LanService
from lc01_lan.ui.main_window import LanWindow
from lc01_lan.ui.packet_viewer import show_packet


def main():
    parser = argparse.ArgumentParser(description='LC01 局域网双端演示')
    parser.add_argument('--name', default=socket.gethostname(), help='附近设备显示名称')
    parser.add_argument('--port', default='', help='本机 CH9102F 串口')
    parser.add_argument('--software', action='store_true', help='无板软件验证')
    parser.add_argument('--smoke-test', action='store_true', help='检查界面启动后退出')
    args = parser.parse_args()
    root = tk.Tk()
    if not ssl.HAS_PSK:
        root.withdraw()
        if not args.smoke_test:
            messagebox.showerror('运行环境不兼容', '需要支持 TLS 外部 PSK 的 Python 3.13 或更新版本。')
        root.destroy()
        return 1
    if args.smoke_test:
        root.withdraw()
    app = LanWindow(root, Settings(name=args.name, port=args.port, software=args.software),
                    start=not args.smoke_test)
    if args.smoke_test:
        root.update_idletasks()
        assert app.landing.send.instate(['disabled'])
        assert app.landing.text.cget('state') == 'disabled'
        show_packet(root, b'\x17\x03\x03\x00\x01\x00', 'TLS_CHACHA20_POLY1305_SHA256', True)
        root.update_idletasks()
        listener = LanService('LC01 smoke test', 'software', lambda *_args, **_values: None,
                              ('127.0.0.1',))
        listener.close()
        app.close()
    else:
        root.mainloop()
    return 0
