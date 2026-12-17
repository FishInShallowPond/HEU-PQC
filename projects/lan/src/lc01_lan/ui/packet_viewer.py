"""Read-only viewer for actual TLS records."""

import tkinter as tk
from tkinter import ttk

from lc01_lan.ui.theme import GREEN, MUTED, PACKET_BG, PACKET_FG, WHITE
from lc01_lan.ui.widgets import copy_with_feedback, label


def show_packet(parent, packet, cipher, outgoing, *, image_first=False):
    dialog = tk.Toplevel(parent, bg=WHITE)
    dialog.title('图片首段 TLS 密文' if image_first else 'TLS 密文报文')
    dialog.geometry('720x456')
    dialog.minsize(595, 305)
    dialog.transient(parent)
    direction = '本机 → 对端' if outgoing else '对端 → 本机'
    header = tk.Frame(dialog, bg=WHITE, padx=18, pady=13)
    header.pack(fill='x')
    label(header, direction, size=14, bold=True).pack(anchor='w')
    scope = '图片首段 · ' if image_first else ''
    label(header, f'{scope}{cipher}  ·  {len(packet):,} 字节', color=MUTED, size=9).pack(anchor='w', pady=(4, 0))
    code = tk.Frame(dialog, bg=PACKET_BG)
    code.pack(fill='both', expand=True, padx=18)
    code.columnconfigure(0, weight=1)
    code.rowconfigure(0, weight=1)
    body = tk.Text(code, wrap='none', font=('Consolas', 11), relief='flat', bg=PACKET_BG, fg=PACKET_FG,
                   selectbackground=GREEN, padx=13, pady=11)
    body.grid(row=0, column=0, sticky='nsew')
    scroll = ttk.Scrollbar(code, orient='vertical', command=body.yview, style='Chat.Vertical.TScrollbar')
    scroll.grid(row=0, column=1, sticky='ns')
    body.configure(yscrollcommand=scroll.set)
    rows = [packet[index:index + 16].hex(' ').upper() for index in range(0, len(packet), 16)]
    body.insert('1.0', '\n'.join(f'{index * 16:04X}  {value}' for index, value in enumerate(rows)))
    body.configure(state='disabled')
    footer = tk.Frame(dialog, bg=WHITE, padx=18, pady=10)
    footer.pack(fill='x')
    ttk.Button(footer, text='关闭', command=dialog.destroy).pack(side='right')
    copy = ttk.Button(footer, text='复制报文', style='Primary.TButton')
    copy.configure(command=lambda: copy_with_feedback(parent, copy, '\n'.join(rows), '复制报文'))
    copy.pack(side='right', padx=(0, 8))
    dialog.bind('<Escape>', lambda _event: dialog.destroy())
