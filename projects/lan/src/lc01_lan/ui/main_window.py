"""Tk desktop UI for independent LAN conversations selected by device."""

import base64
from collections import Counter, OrderedDict
from dataclasses import replace
from datetime import datetime
from importlib import resources
from itertools import count
from pathlib import Path
import ipaddress
import os
import queue
import tempfile
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from lc01_demo.device.ch9102 import CH9102_USB_ID
from lc01_demo.device.port_discovery import connected_ports

from lc01_lan.application.chat_session import Session
from lc01_lan.config import CIPHERS, Settings, mode_algorithm_choices
from lc01_lan.transport.framing import ProtocolError
from lc01_lan.transport.lan_service import LanService, Peer
from lc01_lan.ui.packet_viewer import show_packet
from lc01_lan.ui.theme import (
    CHAT, ERROR, FONT, GREEN, GREEN_DARK, GREEN_LIGHT, INK, LEFT, LINE, MUTED, TINT, TRAFFIC_CIPHERS, WHITE,
)
from lc01_lan.ui.widgets import MessageBubble, copy_with_feedback, label, sync_scrollbar


MAX_SESSIONS = 8
MAX_CONVERSATIONS = 16
IMAGE_HISTORY_BYTES = 64 * 1024 * 1024  # Whole window, including saved originals.
IMAGE_THUMBNAIL_COUNT = 96
IMAGE_PENDING_UI = 4
IMAGE_FILETYPES = (('支持的图片', '*.png *.jpg *.jpeg *.webp'), ('所有文件', '*.*'))
HARDWARE_MODE = '软硬件协同'
SOFTWARE_MODE = '纯软件'


def _mode_name(software):
    return SOFTWARE_MODE if software else HARDWARE_MODE


def _device_badges(root):
    # PhotoImage retains its own colors even on the selected Treeview row.
    badges = {}
    for connected in (False, True):
        for unread in (False, True):
            image = tk.PhotoImage(master=root, width=26, height=16)
            if connected:
                for x, y in enumerate((7, 8, 9, 10, 9, 8, 7, 6, 5, 4)):
                    image.put(GREEN, to=(x + 1, y, x + 3, y + 2))
            if unread:
                for y, radius in enumerate((2, 3, 4, 4, 4, 4, 3, 2), 4):
                    image.put('#D92D40', to=(18 - radius, y, 18 + radius, y + 1))
            badges[connected, unread] = image
    return badges


class ConversationPane:
    def __init__(self, owner, peer=None):
        self.owner = owner
        self.root = owner.root
        self.peer = peer
        peer_name = peer.name if peer else None
        self.frame = tk.Frame(owner.chat_area, bg=CHAT)
        self.headline = tk.StringVar(value=peer_name or '安全会话')
        self.connection = tk.StringVar(value='握手准备中' if peer_name else '未连接')
        self.empty_hint = tk.StringVar(
            value='从左侧选择设备发起会话，也可以等待对方邀请。')
        self.composer_hint = tk.StringVar()
        self.traffic_cipher = '等待建立会话'
        self.session = None
        self.handshake_log = None
        self.chat_labels = []
        self.notice_labels = []
        self.unread = False
        self.manual_target = None
        self.pending = ''
        self._build_chat()
        self._buttons()

    def begin(self, session):
        self.session = session
        self.connection.set('握手准备中')
        self.traffic_cipher = '等待建立会话'
        self.empty.place_forget()
        self.handshake_log = tk.Frame(self.timeline, bg=CHAT)
        self.handshake_log.pack(fill='x', pady=(5, 0))
        self._buttons()

    def _buttons(self):
        active = self.session is not None and not self.session.stopped.is_set()
        ready = active and self.session.ready.is_set()
        self.end.configure(text='取消连接' if active and not ready else '结束会话',
                           state='normal' if active else 'disabled')
        if self.session is None:
            self.end.grid_remove()
            if self.peer:
                self.dismiss.grid(row=0, column=2, rowspan=2, padx=(8, 6))
        else:
            self.dismiss.grid_remove()
            self.end.grid()
        self.text.configure(state='normal' if ready else 'disabled')
        self._update_send()
        self._update_image_send()
        self.composer_hint.set('Enter 发送  ·  Shift+Enter 换行' if ready else '安全会话建立后可发送消息')
        self.state_label.configure(fg=GREEN if ready else ERROR if self.connection.get() == '会话失败' else MUTED)
        self.config_button.configure(text='收起配置' if self.owner.sidebar_visible else '连接设置')

    def _build_chat(self):
        main = self.frame
        main.rowconfigure(1, weight=1)
        main.columnconfigure(0, weight=1)
        header = tk.Frame(main, bg=WHITE, padx=19, pady=12)
        header.grid(row=0, sticky='ew')
        header.columnconfigure(1, weight=1)
        badge = tk.Canvas(header, width=44, height=44, bg=WHITE, highlightthickness=0)
        badge.grid(row=0, column=0, rowspan=2, padx=(0, 11))
        badge.create_oval(2, 2, 42, 42, fill=TINT, outline='')
        badge.create_rectangle(16, 20, 28, 30, fill=GREEN, outline='')
        badge.create_arc(17, 14, 27, 25, start=0, extent=180, style='arc', width=2, outline=GREEN)
        badge.create_oval(21, 23, 23, 26, fill=WHITE, outline='')
        label(header, variable=self.headline, size=15, bold=True, anchor='w').grid(
            row=0, column=1, sticky='ew')
        self.state_label = label(header, variable=self.connection, color=MUTED, size=9)
        self.state_label.grid(row=1, column=1, sticky='w')
        self.end = ttk.Button(header, text='结束会话', command=self._end)
        self.end.grid(row=0, column=2, rowspan=2, padx=(8, 6))
        self.dismiss = ttk.Button(header, text='清除记录', command=lambda: self.owner._dismiss(self))
        self.config_button = ttk.Button(header, text='收起配置', command=self.owner._toggle_sidebar)
        self.config_button.grid(row=0, column=3, rowspan=2)

        history = tk.Frame(main, bg=CHAT)
        history.grid(row=1, sticky='nsew')
        history.rowconfigure(0, weight=1)
        history.columnconfigure(0, weight=1)
        self.canvas = tk.Canvas(history, bg=CHAT, highlightthickness=0)
        self.canvas.grid(row=0, column=0, sticky='nsew')
        bar = ttk.Scrollbar(history, orient='vertical', command=self.canvas.yview,
                            style='Chat.Vertical.TScrollbar')
        bar.grid(row=0, column=1, sticky='ns')
        self.canvas.configure(yscrollcommand=lambda start, end: sync_scrollbar(bar, start, end))
        self.timeline = tk.Frame(self.canvas, bg=CHAT)
        self.timeline_window = self.canvas.create_window((0, 0), window=self.timeline, anchor='nw')
        self.canvas.bind('<Configure>', self._resize_timeline)
        self.timeline.bind('<Configure>', lambda _: self.canvas.configure(scrollregion=self.canvas.bbox('all')))
        self.empty = tk.Frame(history, bg=CHAT)
        label(self.empty, '开始安全会话', bg=CHAT, size=16, bold=True).pack()
        label(self.empty, variable=self.empty_hint, bg=CHAT, color=MUTED, size=10,
                    wraplength=310, justify='center').pack(pady=(7, 0))
        self.empty.place(relx=.5, rely=.43, anchor='center')

        self.prompt = tk.Frame(main, bg=TINT, padx=15, pady=11, highlightthickness=1,
                               highlightbackground='#C6E4D4')
        self.prompt.grid(row=2, sticky='ew', padx=14, pady=(0, 9))
        self.prompt.grid_remove()
        composer = tk.Frame(main, bg=WHITE, padx=12, pady=10, highlightbackground=LINE, highlightthickness=1)
        composer.grid(row=3, sticky='ew', padx=14, pady=(0, 14))
        composer.columnconfigure(0, weight=1)
        self.text = tk.Text(composer, height=3, wrap='word', relief='flat', bg=WHITE, fg=INK,
                            insertbackground=GREEN, font=(FONT, 11), padx=4, pady=4, undo=True)
        self.text.grid(row=0, column=0, columnspan=3, sticky='ew')
        self.text.bind('<Return>', self._send)
        self.text.bind('<Shift-Return>', lambda _event: None)
        self.text.bind('<<Modified>>', self._draft_changed)
        ttk.Separator(composer).grid(row=1, column=0, columnspan=3, sticky='ew', pady=(4, 8))
        label(composer, variable=self.composer_hint, size=9, color=MUTED).grid(
            row=2, column=0, sticky='w')
        self.send = ttk.Button(composer, text='发送', command=self._send, style='Primary.TButton', width=9)
        self.image_button = ttk.Button(composer, text='发送图片…', command=self._choose_image)
        self.image_button.grid(row=2, column=1, padx=(6, 0))
        self.send.grid(row=2, column=2, padx=(8, 0))

    def _update_send(self):
        ready = self.session and self.session.ready.is_set()
        has_text = bool(self.text.get('1.0', 'end-1c').strip())
        self.send.configure(state='normal' if ready and has_text else 'disabled')

    def _update_image_send(self):
        session = self.session
        supported = bool(session and session.ready.is_set() and session.images_supported)
        pending = supported and session.image_pending.is_set()
        self.image_button.configure(state='normal' if supported and not pending else 'disabled',
                                    text='图片发送中…' if pending else '发送图片…')

    def _choose_image(self):
        session = self.session
        if not session or not session.ready.is_set() or self.owner.current is not self:
            return
        path = filedialog.askopenfilename(parent=self.root, title='选择要发送的图片',
                                          filetypes=IMAGE_FILETYPES)
        if not path or self.session is not session or self.owner.current is not self:
            return
        try:
            session.send_image(Path(path))
        except ProtocolError as exc:
            self._line(str(exc), error=True)
        self._update_image_send()

    def _draft_changed(self, _event):
        if self.text.edit_modified():
            self.text.edit_modified(False)
            self._update_send()

    def _send(self, _event=None):
        if self.owner.current is not self:
            return 'break'
        if self.session and self.session.ready.is_set():
            text = self.text.get('1.0', 'end-1c')
            if not text.strip():
                return 'break'
            try:
                self.session.send(text)
            except ProtocolError as exc:
                self._line(str(exc), error=True)
            else:
                self.text.delete('1.0', 'end')
        return 'break'

    def _end(self):
        if self.session:
            self._hide_prompt()
            self.session.close()
            self.owner._render_peers()
            self.connection.set('会话结束中')
            self._buttons()

    @staticmethod
    def _bubble_width(view_width):
        return max(150, min(494, int(view_width * .72) - 48))

    def _resize_timeline(self, event):
        follow = self.canvas.yview()[1] >= .98
        self.canvas.itemconfigure(self.timeline_window, width=event.width)
        for label in self.chat_labels:
            label.configure(wraplength=self._bubble_width(event.width))
        for label in self.notice_labels:
            label.configure(wraplength=max(150, min(500, event.width - 42)))
        if follow:
            self.root.after_idle(self._scroll_down)

    def _scroll_down(self):
        if not self.canvas.winfo_exists():
            return
        self.canvas.configure(scrollregion=self.canvas.bbox('all'))
        self.canvas.yview_moveto(1)

    def _line(self, text, *, error=False, parent=None):
        follow = self.canvas.yview()[1] >= .98
        notice = label(parent or self.timeline, text, bg=CHAT, color=ERROR if error else MUTED, size=9,
                            wraplength=max(150, min(500, self.canvas.winfo_width() - 42)), justify='center')
        notice.pack(padx=14, pady=6)
        self.notice_labels.append(notice)
        if follow:
            self.root.after_idle(self._scroll_down)

    def _summarize_handshake(self):
        log = self.handshake_log
        log.pack_forget()
        summary = tk.Frame(self.timeline, bg=CHAT)
        summary.pack(pady=(12, 5))
        label(summary, '双向认证通过  ·  TLS 1.3', bg=CHAT, color=MUTED, size=9).pack(side='left')
        details = ttk.Button(summary, text='查看握手', style='ChatLink.TButton')

        def toggle():
            if log.winfo_manager():
                log.pack_forget()
                details.configure(text='查看握手')
            else:
                log.pack(before=summary, fill='x', pady=(5, 0))
                details.configure(text='收起握手')

        details.configure(command=toggle)
        details.pack(side='left', padx=(5, 0))

    def _message(self, outgoing, text, packet, cipher, image=None, **_ignored):
        follow = outgoing or self.canvas.yview()[1] >= .98
        row = tk.Frame(self.timeline, bg=CHAT)
        row.pack(fill='x', padx=21, pady=(10, 4))
        side = 'e' if outgoing else 'w'
        label(row, ('本机' if outgoing else self.headline.get()) + '  ' +
                    datetime.now().strftime('%H:%M:%S'), bg=CHAT, color=MUTED, size=9).pack(
            anchor=side, padx=4)
        color = GREEN_LIGHT if outgoing else WHITE
        bubble = MessageBubble(row, color)
        bubble.pack(anchor=side, pady=(4, 0))
        actions = tk.Frame(row, bg=CHAT)
        actions.pack(side='bottom', anchor=side, pady=(1, 0))
        if image is None:
            content = label(bubble.body, text, bg=color, size=11,
                            wraplength=self._bubble_width(self.canvas.winfo_width()), justify='left')
            content.pack(anchor='w')
            self.chat_labels.append(content)
        else:
            preview = label(bubble.body, '暂无缩略图', bg=color, color=MUTED, size=10)
            preview.pack(anchor='w')
            try:
                thumbnail = tk.PhotoImage(master=self.root, format='png',
                                          data=base64.b64encode(image.thumbnail).decode('ascii'))
            except tk.TclError:
                pass
            else:
                preview.configure(image=thumbnail, text='')
                preview.thumbnail = thumbnail
            label(bubble.body, f'{image.format} · {image.width} × {image.height}',
                  bg=color, size=9, color=MUTED).pack(anchor='w', pady=(4, 0))
            save = ttk.Button(actions, text='保存原图…', style='ChatLink.TButton')
            save.pack(side='left')
            key = str(preview)
            save.configure(command=lambda: self.owner._save_image(self, key))
            preview.bind('<Destroy>', lambda _event: self.owner._forget_image(key))
            self.owner._remember_image(key, image, preview, save)
        bubble.after_idle(bubble._fit)
        if packet:
            packet_button = '首段报文' if image is not None else '显示报文'
            ttk.Button(actions, text=packet_button, style='ChatLink.TButton',
                       command=lambda first=image is not None: show_packet(
                           self.root, packet, cipher, outgoing, image_first=first)).pack(side='left')
        if follow:
            self.root.after_idle(self._scroll_down)

    def _hide_prompt(self):
        self.pending = ''
        self.prompt.grid_remove()
        for child in self.prompt.winfo_children():
            child.destroy()

    def _show_prompt(self, stage, title, detail, button):
        self._hide_prompt()
        self.pending = '待接听' if stage == 'invite' else '待核对'
        self.prompt.grid()
        session = self.session
        label(self.prompt, title, bg=TINT, size=11, bold=True).pack(anchor='w')
        if stage == 'fingerprint':
            label(self.prompt, '请当面或通过可信渠道核对两端的完整指纹。', bg=TINT,
                        color=MUTED, size=9, wraplength=355, justify='left').pack(anchor='w', pady=(3, 5))
            groups = [detail[i:i + 8] for i in range(0, len(detail), 8)]
            lines = '\n'.join('  '.join(groups[i:i + 4]) for i in range(0, len(groups), 4))
            tk.Label(self.prompt, text=lines, bg=WHITE, fg=GREEN_DARK, font=('Consolas', 10, 'bold'),
                     justify='left', anchor='w', padx=9, pady=5).pack(anchor='w', pady=(0, 8))
        else:
            label(self.prompt, detail, bg=TINT, color=MUTED, wraplength=370, justify='left').pack(
                anchor='w', pady=(4, 8))

        def choose(accepted):
            if (self.owner.current is not self or self.session is not session
                    or session.waiting_for != stage or session.stopped.is_set()):
                return
            if accepted and stage == 'invite':
                # The worker awaits the invitation decision here. Re-read only local
                # serial parameters; the offered suite, mode and identity stay fixed.
                local = self.owner.settings
                proposed = replace(session.settings, port=local.port, baud=local.baud,
                                   reset_ms=local.reset_ms)
                issue = self.owner._session_issue(proposed, ignored=session)
                if issue:
                    messagebox.showinfo('暂时无法接听', issue, parent=self.root)
                    return
                session.settings = proposed
            self._hide_prompt()
            if accepted:
                self.connection.set('本机已核对，等待对端确认' if stage == 'fingerprint' else '已接听，正在握手')
            session.choose(stage, accepted)
            self.owner._render_peers()

        actions = tk.Frame(self.prompt, bg=TINT)
        actions.pack(fill='x')
        ttk.Button(actions, text='拒绝', command=lambda: choose(False)).pack(side='left')
        ttk.Button(actions, text=button, style='Primary.TButton',
                   command=lambda: choose(True)).pack(side='left', padx=7)
        if stage == 'fingerprint':
            copy = ttk.Button(actions, text='复制指纹', style='CardLink.TButton')
            copy.configure(command=lambda: copy_with_feedback(self.root, copy, detail, '复制指纹'))
            copy.pack(side='right')


class LanWindow:
    def __init__(self, root, settings, *, start=True):
        self.root = root
        self.settings = settings
        self.default_choice = self._choice(settings)
        self.choices = {}
        self.network = None
        self.generation = 0
        self.events = queue.Queue()
        self.peers = {}
        self.conversations = {}
        # Accepted sockets stay unbound until their invitation identifies a row.
        self.sessions = {}
        self.incoming_ids = count()
        self.image_cache = OrderedDict()
        self.image_origins = {}
        self.image_bytes = 0
        self.image_slots = threading.BoundedSemaphore(IMAGE_PENDING_UI)
        self.image_overflow = set()
        self.image_overflow_lock = threading.Lock()
        self.badges = _device_badges(root)
        self.sidebar_visible = True
        self.closing = threading.Event()
        self.pending_auto = start
        self.applying = False
        self._make_styles()

        self.name = tk.StringVar(value=settings.name)
        self.port = tk.StringVar(value=settings.port)
        self.baud = tk.StringVar(value=str(settings.baud))
        self.reset = tk.StringVar(value=str(settings.reset_ms))
        self.local = tk.StringVar(value='正在启动局域网接听')
        self.local_mode = tk.StringVar()
        self.local_address = tk.StringVar()
        self.nearby = tk.StringVar(value='等待启用接听')
        self.kem = tk.StringVar()
        self.signature = tk.StringVar()
        self.mode = tk.StringVar()
        self.cipher_choice = tk.StringVar()
        self.chat_settings_title = tk.StringVar(value='会话设置')
        self.chat_settings_note = tk.StringVar()
        self.traffic_cipher = tk.StringVar(value='等待建立会话')
        self._build()
        self._sync_sidebar()
        self._ports()
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.after(40, self._poll)
        root.after(80, self._auto_start)
        root.after(2000, self._refresh_ports)

    def _make_styles(self):
        self.root.title('LC01 局域网安全会话')
        self.root.geometry('1150x750')
        self.root.minsize(930, 640)
        self.root.configure(bg=WHITE)
        icon = resources.files('lc01_demo').joinpath('assets/lc01.ico')
        try:
            self.root.iconbitmap(str(icon))
        except tk.TclError:
            pass
        self.root.option_add('*Font', (FONT, 10))
        style = ttk.Style(self.root)
        style.theme_use('clam')
        style.configure('TButton', padding=(12, 8), background=WHITE, foreground=INK,
                        bordercolor=LINE, focusthickness=1, focuscolor=GREEN)
        style.map('TButton', background=[('active', CHAT)], foreground=[('disabled', MUTED)])
        style.configure('Primary.TButton', background=GREEN, foreground=WHITE, bordercolor=GREEN)
        style.map('Primary.TButton', background=[('disabled', '#E8EEEA'), ('active', GREEN_DARK)],
                  foreground=[('disabled', MUTED)], bordercolor=[('disabled', '#E8EEEA')])
        for name, background in (('SideLink.TButton', LEFT), ('ChatLink.TButton', CHAT),
                                 ('CardLink.TButton', TINT)):
            style.configure(name, background=background, foreground=GREEN_DARK, padding=(7, 4),
                            borderwidth=0, relief='flat', bordercolor=background)
            style.map(name, background=[('active', '#E4F0E8')], foreground=[('disabled', MUTED)])
        style.configure('Nearby.Treeview', rowheight=43, background=LEFT, fieldbackground=LEFT,
                        foreground=INK, borderwidth=0, bordercolor=LEFT, font=(FONT, 10))
        style.map('Nearby.Treeview', background=[('selected', GREEN_LIGHT)],
                  foreground=[('selected', GREEN_DARK)])
        style.configure('Chat.Vertical.TScrollbar', arrowsize=10, background='#CDDAD3',
                        troughcolor=CHAT, bordercolor=CHAT, lightcolor='#CDDAD3', darkcolor='#CDDAD3')
        style.configure('TCheckbutton', background=WHITE, foreground=INK)

    def _build(self):
        self.root.columnconfigure(1, weight=1)
        self.root.rowconfigure(0, weight=1)
        self._build_navigation()
        self.chat_area = tk.Frame(self.root, bg=CHAT)
        self.chat_area.grid(row=0, column=1, sticky='nsew')
        self.chat_area.rowconfigure(0, weight=1)
        self.chat_area.columnconfigure(0, weight=1)
        self.landing = ConversationPane(self)
        self.current = self.landing
        self.current.frame.grid(row=0, column=0, sticky='nsew')
        self.root.bind('<FocusIn>', self._mark_visible_read, add='+')
        self.root.bind('<MouseWheel>', self._wheel)
        self._build_sidebar()
        self._buttons()

    def _build_navigation(self):
        navigation = tk.Frame(self.root, bg=LEFT, padx=14, pady=20, width=216,
                              highlightbackground=LINE, highlightthickness=1)
        navigation.grid(row=0, column=0, sticky='ns')
        navigation.grid_propagate(False)
        navigation.rowconfigure(2, weight=1)
        navigation.columnconfigure(0, weight=1)
        label(navigation, '附近设备', bg=LEFT, size=15, bold=True).grid(sticky='w')
        label(navigation, variable=self.nearby, bg=LEFT, color=MUTED, size=9,
                    wraplength=177, justify='left').grid(sticky='w', pady=(5, 14))
        device_area = tk.Frame(navigation, bg=LEFT)
        device_area.grid(row=2, column=0, sticky='nsew')
        device_area.columnconfigure(0, weight=1)
        device_area.rowconfigure(0, weight=1)
        self.device_list = ttk.Treeview(device_area, columns=('mode',), show='tree',
                                       style='Nearby.Treeview', selectmode='browse')
        self.device_list.column('#0', width=129, minwidth=90, stretch=True)
        self.device_list.column('mode', width=53, minwidth=53, stretch=False, anchor='center')
        self.device_list.grid(row=0, column=0, sticky='nsew')
        scroll = ttk.Scrollbar(device_area, orient='vertical', command=self.device_list.yview,
                               style='Chat.Vertical.TScrollbar')
        scroll.grid(row=0, column=1, sticky='ns')
        self.device_list.configure(yscrollcommand=lambda start, end: sync_scrollbar(scroll, start, end))
        self.device_list.bind('<<TreeviewSelect>>', self._show_selected)
        self.device_list.bind('<ButtonRelease-1>', self._focus_composer)
        self.device_list.bind('<Double-Button-1>', lambda _event: self._call_selected())
        self.device_list.bind('<Return>', lambda _event: self._call_selected())
        self.call = ttk.Button(navigation, text='发起会话', command=self._call_selected, style='Primary.TButton')
        self.call.grid(row=3, column=0, sticky='ew', pady=(10, 2))
        self.advanced = ttk.Button(navigation, text='按地址添加…', command=self._manual_call,
                                   style='SideLink.TButton')
        self.advanced.grid(row=4, column=0, sticky='ew', pady=(2, 7))
        ttk.Separator(navigation).grid(sticky='ew', pady=(3, 10))
        label(navigation, variable=self.local_mode, bg=LEFT, color=MUTED, size=9).grid(sticky='w')

    def _build_sidebar(self):
        self.sidebar = tk.Frame(self.root, width=280, bg=WHITE, padx=16, pady=16,
                                highlightbackground=LINE, highlightthickness=1)
        self.sidebar.grid(row=0, column=2, sticky='ns')
        self.sidebar.grid_propagate(False)
        self.sidebar.columnconfigure(1, weight=1)
        label(self.sidebar, '连接设置', size=15, bold=True).grid(
            row=0, column=0, columnspan=2, sticky='w', pady=(0, 11))
        status = tk.Frame(self.sidebar, bg=TINT, padx=10, pady=8)
        status.grid(row=1, column=0, columnspan=2, sticky='ew', pady=(0, 13))
        status.columnconfigure(0, weight=1)
        label(status, variable=self.local, bg=TINT, color=GREEN_DARK, size=9, justify='left',
                    anchor='w', wraplength=220).grid(row=0, column=0, columnspan=2, sticky='ew')
        self.address_box = ttk.Combobox(status, textvariable=self.local_address, state='readonly', width=14)
        self.address_box.grid(row=1, column=0, sticky='ew', pady=(6, 0))
        self.address_copy = ttk.Button(status, text='复制地址', style='CardLink.TButton',
                                       command=self._copy_address)
        self.address_copy.grid(row=1, column=1, padx=(5, 0), pady=(6, 0))
        self._show_addresses(())
        for row, title, variable in ((2, '本机名称', self.name), (3, '本机串口', self.port),
                                      (4, '波特率', self.baud), (5, '复位时长（ms）', self.reset)):
            label(self.sidebar, title).grid(row=row, column=0, sticky='w', pady=5, padx=(0, 6))
            if variable is self.port:
                self.port_box = ttk.Combobox(self.sidebar, textvariable=variable, width=11)
                field = self.port_box
            else:
                field = ttk.Entry(self.sidebar, textvariable=variable, width=11)
            field.grid(row=row, column=1, sticky='ew', pady=5)
        ttk.Button(self.sidebar, text='刷新串口', command=self._ports).grid(
            row=6, column=0, sticky='ew', pady=(6, 4))
        self.apply = ttk.Button(self.sidebar, text='应用并接听', command=self._apply_settings,
                                 style='Primary.TButton')
        self.apply.grid(row=6, column=1, sticky='ew', padx=(6, 0), pady=(6, 4))
        ttk.Separator(self.sidebar).grid(row=7, column=0, columnspan=2, sticky='ew', pady=(8, 11))
        label(self.sidebar, variable=self.chat_settings_title, size=13, bold=True, anchor='w').grid(
            row=8, column=0, columnspan=2, sticky='ew', pady=(0, 4))
        self.chat_setting_boxes = {}
        for row, key, title, variable in (
            (9, 'mode', '通信模式', self.mode),
            (10, 'signature', '签名算法', self.signature),
            (11, 'kem', '封装算法', self.kem),
            (12, 'cipher', '对称加密', self.cipher_choice),
        ):
            label(self.sidebar, title, color=MUTED, size=9).grid(
                row=row, column=0, sticky='w', pady=3, padx=(0, 5))
            box = ttk.Combobox(self.sidebar, textvariable=variable, width=15, state='readonly')
            box.grid(row=row, column=1, sticky='ew', pady=3)
            box.bind('<<ComboboxSelected>>', self._choice_changed)
            self.chat_setting_boxes[key] = box
        label(self.sidebar, 'TLS 通道', color=MUTED, size=9).grid(
            row=13, column=0, sticky='w', pady=5, padx=(0, 5))
        label(self.sidebar, variable=self.traffic_cipher, size=9, wraplength=143, justify='left').grid(
            row=13, column=1, sticky='w', pady=5)
        label(self.sidebar, variable=self.chat_settings_note, color=MUTED, size=9,
              wraplength=228, justify='left', anchor='w').grid(
            row=14, column=0, columnspan=2, sticky='ew', pady=(2, 0))

    def _show_addresses(self, addresses):
        self.address_box.configure(values=addresses)
        self.local_address.set(addresses[0] if addresses else '')
        if addresses:
            self.address_box.grid()
            self.address_copy.grid()
        else:
            self.address_box.grid_remove()
            self.address_copy.grid_remove()

    def _copy_address(self):
        copy_with_feedback(self.root, self.address_copy, self.local_address.get(), '复制地址')

    def _toggle_sidebar(self):
        self.sidebar_visible = not self.sidebar_visible
        if not self.sidebar_visible:
            self.sidebar.grid_remove()
        else:
            self.sidebar.grid()
        for pane in (self.landing, *self.conversations.values()):
            pane._buttons()

    @staticmethod
    def _choice(settings):
        return settings.software, settings.kem, settings.signature, settings.cipher

    def _settings_for(self, key):
        software, kem, signature, cipher = self.choices.get(key, self.default_choice)
        kems, signatures = mode_algorithm_choices(software)
        return replace(self.settings, software=software,
                       kem=kem if kem in kems else kems[0],
                       signature=signature if signature in signatures else signatures[0],
                       cipher=cipher)

    def _choice_changed(self, _event=None):
        key = self._selected()
        pane = self.conversations.get(key)
        if key is not None and not (pane and pane.session):
            self.choices[key] = (self.mode.get() == SOFTWARE_MODE, self.kem.get(),
                                 self.signature.get(), self.cipher_choice.get())
        self._sync_sidebar()
        self._buttons()

    def _sync_sidebar(self):
        key = self._selected()
        pane = self.conversations.get(key)
        peer = self._known_devices().get(key)
        active = pane.session if pane else None
        settings = active.settings if active else self._settings_for(key)
        software, kem, signature, cipher = self._choice(settings)
        kems, signatures = mode_algorithm_choices(software)
        current = (('mode', self.mode, _mode_name(software), (HARDWARE_MODE, SOFTWARE_MODE)),
                   ('signature', self.signature, signature, signatures),
                   ('kem', self.kem, kem, kems),
                   ('cipher', self.cipher_choice, cipher, CIPHERS))
        for field, var, value, choices in current:
            var.set(value)
            self.chat_setting_boxes[field].configure(
                values=choices, state='readonly' if key is not None and not active else 'disabled')
        peer_name = peer.name if not pane and peer else pane.headline.get() if pane else ''
        self.chat_settings_title.set(f'会话设置 · {peer_name[:13]}' if peer_name else '会话设置')
        self.traffic_cipher.set(pane.traffic_cipher if pane else '未连接')
        if active:
            note = settings.provider_note + '\n本次会话的模式和算法已锁定。'
        elif key is None:
            note = '选择左侧设备后设置。'
        elif not software and not self.settings.port:
            note = '协同模式需先配置本机串口，也可改选纯软件。'
        else:
            note = settings.provider_note + '\n用于下次连接。'
        self.chat_settings_note.set(note)

    def _ports(self):
        ports = connected_ports()
        self.port_box.configure(values=[entry.device for entry in ports])
        detected = [entry.device for entry in ports if (entry.vid, entry.pid) == CH9102_USB_ID]
        if not self.port.get().strip() and len(detected) == 1:
            self.port.set(detected[0])

    def _auto_start(self):
        if self.pending_auto:
            self._apply_settings()

    def _refresh_ports(self):
        if not self.closing.is_set():
            if not self.port.get():
                self._ports()
            self.root.after(2000, self._refresh_ports)

    def _apply_settings(self):
        if self.applying or self.closing.is_set():
            return
        try:
            settings = replace(self.settings, name=self.name.get().strip(),
                               port=self.port.get().strip().upper(), baud=int(self.baud.get()),
                               reset_ms=int(self.reset.get()))
            settings.validate_listener()
        except ValueError as exc:
            self.local.set(str(exc))
            return
        self.pending_auto = False
        if self.network and settings.name == self.settings.name:
            self.settings = settings
            self.local.set('本机串口设置已应用 · 继续接听')
            self.local_mode.set(f'本机串口：{settings.port}' if settings.port else '本机串口未配置')
            self._sync_sidebar()
            self._buttons()
            return
        if self.sessions:
            self.local.set('请先结束已有会话，再修改本机名称。')
            return
        self.applying = True
        self.settings = settings
        self.generation += 1
        generation = self.generation
        current, self.network = self.network, None
        self.peers.clear()
        self._render_peers()
        self._sync_sidebar()
        self._show_addresses(())
        self.local.set('正在启动局域网接听')
        self.apply.state(['disabled'])

        def emit(kind, **data):
            if self.closing.is_set():
                if kind == 'incoming':
                    data['connection'].close()
                return
            self.events.put((kind, dict(data, generation=generation)))

        def start_network():
            if current:
                current.close()
            try:
                service = LanService(settings.name, '', emit)
            except Exception as exc:
                emit('network_error', message=str(exc))
            else:
                if self.closing.is_set():
                    service.close()
                else:
                    emit('network_up', service=service)

        threading.Thread(target=start_network, daemon=True).start()

    def _selected(self):
        selection = self.device_list.selection()
        return selection[0] if selection else None

    def _known_devices(self):
        # Discovery can temporarily vanish while TLS and the conversation remain live.
        return {key: pane.peer for key, pane in self.conversations.items()} | self.peers

    def _address_matches(self, address, peer):
        if address in peer.addresses:
            return True
        # A manual loopback connection may point to another locally advertised instance.
        return bool(self.network and ipaddress.IPv4Address(address).is_loopback
                    and set(peer.addresses).intersection(self.network.addresses))

    def _device_key(self, address, port, name=None):
        # Never merge on an IP or display name alone. Older clients do not send a port.
        matches = [key for key, peer in self._known_devices().items()
                   if self._address_matches(address, peer)
                   and (not port or peer.port == port)
                   and (name is None or name == peer.name or peer.name == address)]
        if len(matches) == 1:
            return matches[0]
        if port:
            key = f'endpoint:{address}:{port}'
            if key not in self.conversations or name is None:
                return key
        return None

    def _discovered(self, key, peer):
        if not peer:
            self.peers.pop(key, None)
            self._render_peers()
            return
        self.peers[key] = peer
        # An invitation/manual call can precede the mDNS announcement. Adopt its
        # existing pane and selection rather than inserting a second conversation.
        aliases = [old for old, pane in self.conversations.items()
                   if old.startswith('endpoint:') and pane.peer.port == peer.port
                   and self._address_matches(pane.peer.addresses[0], peer)
                   and pane.peer.name in (peer.name, pane.peer.addresses[0])]
        selected = self._selected()
        if key not in self.conversations and len(aliases) == 1:
            old = aliases[0]
            pane = self.conversations.pop(old)
            if old in self.choices:
                self.choices[key] = self.choices.pop(old)
            pane.peer = peer
            pane.headline.set(peer.name)
            self.conversations[key] = pane
            if selected == old:
                selected = key
        self._render_peers()
        if selected == key:
            self._select(key)

    def _render_peers(self):
        devices = self._known_devices()
        keys = sorted(devices, key=lambda key: (devices[key].name.casefold(), key))
        names = Counter(peer.name for peer in devices.values())
        tree = self.device_list
        for old in tree.get_children():
            if old not in devices:
                tree.delete(old)
        for index, key in enumerate(keys):
            peer = devices[key]
            pane = self.conversations.get(key)
            session = pane.session if pane else None
            connected = bool(session and session.ready.is_set())
            unread = bool(pane and pane.unread)
            status = ('软件' if session.settings.software else '协同') if session else ''
            name = peer.name
            if names[name] > 1:
                suffix = peer.port or peer.addresses[0].rsplit('.', 1)[-1]
                name = f'{name[:2]} · {suffix}'
            if pane and pane.pending:
                status = pane.pending
            elif session and not connected:
                status = '连接中' if not session.stopped.is_set() else '断开中'
            elif not session and key not in self.peers:
                status = '已断开'
            options = dict(text=name, values=(status,), image=self.badges[connected, unread])
            if not tree.exists(key):
                tree.insert('', index, iid=key, **options)
            else:
                tree.item(key, **options)
                if tree.index(key) != index:
                    tree.move(key, '', index)
        message = f'{len(self.peers)} 台设备可接听' if self.peers else '正在查找附近设备…'
        self.nearby.set(message if self.network else '等待启用接听')
        if self.current is self.landing:
            self._landing_hint()
        self._buttons()

    def _landing_hint(self):
        peer = self.peers.get(self._selected())
        self.landing.headline.set(peer.name if peer else '安全会话')
        if not self.network:
            hint = '点击「应用并接听」，在局域网中查找设备。'
        elif peer:
            hint = '在右侧选择模式和算法，再点「发起会话」。'
        else:
            hint = '在左侧选择设备，或等待对方邀请。'
        self.landing.empty_hint.set(hint)

    def _select(self, key):
        if self._selected() != key:
            self.device_list.selection_set(key)
        self.device_list.focus(key)
        self.device_list.see(key)
        self._show_selected()

    def _show_selected(self, _event=None):
        pane = self.conversations.get(self._selected(), self.landing)
        if pane is not self.current:
            if str(self.root.tk.call('focus')).startswith(str(self.current.frame) + '.'):
                self.device_list.focus_set()
            self.current.frame.grid_remove()
            self.current = pane
            pane.frame.grid(row=0, column=0, sticky='nsew')
        if pane is self.landing:
            self._landing_hint()
        self._sync_sidebar()
        self._mark_visible_read()
        self._buttons()

    def _focus_composer(self, event):
        row = self.device_list.identify_row(event.y)
        if row and self.conversations.get(row) is self.current:
            if self.current.session and self.current.session.ready.is_set():
                self.current.text.focus_set()

    def _mark_visible_read(self, _event=None):
        if self.current.unread and self._is_viewing(self.current):
            self.current.unread = False
            self.root.after_idle(self.current._scroll_down)
            self._render_peers()

    def _is_viewing(self, pane):
        if self.current is not pane or not self.root.winfo_viewable():
            return False
        # Tcl-owned widgets (e.g. a Combobox popdown) need not have Python objects.
        focused = self.root.tk.call('focus')
        return bool(focused and str(self.root.tk.call('winfo', 'toplevel', focused)) == str(self.root))

    def _call_selected(self):
        key = self._selected()
        peer = self._call_target(key)
        if peer:
            self._begin(key=key, peer=peer)

    def _call_target(self, key):
        pane = self.conversations.get(key)
        if pane and pane.session:
            return None
        return (pane.manual_target if pane else None) or self.peers.get(key)

    def _manual_call(self):
        if not self._can_begin():
            return
        address = simpledialog.askstring('按地址连接', '输入对方配置栏显示的 IP:端口', parent=self.root)
        if not address:
            return
        try:
            host, port = address.strip().rsplit(':', 1)
            host = str(ipaddress.IPv4Address(host))
            port = int(port)
            if not 1 <= port <= 65535:
                raise ValueError()
        except ValueError:
            messagebox.showerror('地址无效', '请输入 IPv4 地址和端口。', parent=self.root)
            return
        key = self._device_key(host, port)
        known = self._known_devices().get(key)
        target = Peer(known.name if known else host, (host,), port, known.mode if known else '')
        pane = self.conversations.get(key)
        if pane is None:
            if len(self.conversations) >= MAX_CONVERSATIONS:
                self.local.set('会话记录已满，请先清除一条已断开的记录。')
                return
            pane = ConversationPane(self, target)
            pane.connection.set('未连接')
            pane.empty_hint.set('在右侧选择模式和算法，再点「发起会话」。')
            self.conversations[key] = pane
        pane.manual_target = target
        self._render_peers()
        self._select(key)

    def _can_begin(self):
        return bool(self.network and not self.closing.is_set() and len(self.sessions) < MAX_SESSIONS)

    def _hardware_busy(self, ignored=None):
        # A physical board has one active handshake. Software and already established
        # TLS sessions do not contend for it. Unclassified incoming sockets do not own it.
        return any(session is not ignored and pane is not None and not session.settings.software
                   and not session.ready.is_set() and not session.stopped.is_set()
                   and pane.pending != '待接听'
                   for session, pane in self.sessions.items())

    def _session_issue(self, settings, *, ignored=None):
        try:
            settings.validate()
        except ValueError as exc:
            return str(exc)
        if not settings.software and self._hardware_busy(ignored):
            return '芯片正在处理另一条会话的握手，请稍后再试。'
        return ''

    def _begin(self, *, key=None, peer=None, incoming=None):
        pane = self.conversations.get(key)
        if pane and pane.session:
            self._select(key)
            return
        if not self._can_begin() or (peer and not pane and len(self.conversations) >= MAX_CONVERSATIONS):
            if incoming is not None:
                incoming.close()
            elif not pane and len(self.conversations) >= MAX_CONVERSATIONS:
                self.local.set('会话记录已满，请先清除一条已断开的记录。')
            return
        settings = self._settings_for(key) if peer else self.settings
        if peer:
            issue = self._session_issue(settings)
            if issue:
                messagebox.showinfo('暂时无法连接', issue, parent=self.root)
                return
        session = Session(settings, self._post_session_event,
                          peer=peer, incoming=incoming, listen_port=self.network.port)
        self.sessions[session] = None
        if peer:
            pane = self._bind_session(session, key, self.peers.get(key, peer))
            if key.startswith('endpoint:'):
                pane.manual_target = peer
            self._select(key)
        self._sync_sidebar()
        self._buttons()
        session.start()

    def _bind_session(self, session, key, peer):
        pane = self.conversations.get(key)
        if not pane:
            pane = ConversationPane(self, peer)
            self.conversations[key] = pane
        pane.peer = peer
        pane.headline.set(peer.name)
        self.sessions[session] = pane
        pane.begin(session)
        self._render_peers()
        return pane

    def _invite(self, session, data):
        address, name, port = data['address'], data['peer_name'], data.get('listen_port')
        key = self._device_key(address, port, name) or f'incoming:{next(self.incoming_ids)}'
        pane = self.conversations.get(key)
        if pane and pane.session:
            # A second socket must never overwrite the existing chat or its prompt.
            session.choose('invite', False)
            return
        if not pane and len(self.conversations) >= MAX_CONVERSATIONS:
            self.local.set('会话记录已满，请先清除一条已断开的记录。')
            session.choose('invite', False)
            return
        peer = self.peers.get(key) or Peer(name, (address,), port or 0)
        pane = self._bind_session(session, key, peer)
        pane.connection.set('收到邀请')
        settings = session.settings
        info = (f'{name} · {address}\n'
                f'连接方式：{_mode_name(settings.software)}\n'
                f'{settings.kem} / {settings.signature} / {settings.cipher}\n'
                f'{settings.provider_note}')
        if self._settings_for(key).software != settings.software:
            info += '\n与本机为该设备预选的模式不同；接听仅改变本次会话。'
        if not settings.software:
            info += '\n接听时会再次检查本机串口和芯片状态。'
        pane._show_prompt('invite', '收到会话邀请', info, '接听')
        self._sync_sidebar()
        self._render_peers()
        if self._selected() == key or (self.current is self.landing and not self._selected()):
            self._select(key)

    def _dismiss(self, pane):
        if pane.session is not None:
            return
        key = self._selected()
        if not messagebox.askyesno('清除记录', '清除该设备的聊天记录和未发送的草稿？', parent=self.root):
            return
        # The modal dialog pumps Tk events; a new session may have arrived meanwhile.
        if pane.session is not None or self.conversations.get(key) is not pane:
            return
        self.conversations.pop(key)
        self.choices.pop(key, None)
        self._show_selected()
        pane.frame.destroy()
        self._render_peers()

    def _buttons(self):
        available = self._can_begin()
        target = self._call_target(self._selected())
        self.call.configure(state='normal' if available and target else 'disabled')
        self.advanced.configure(state='normal' if available else 'disabled')
        self.apply.state(['disabled'] if self.applying else ['!disabled'])

    def _remember_image(self, key, image, preview, save):
        self.image_cache[key] = (preview, save)
        self.image_origins[key] = image
        self.image_bytes += len(image.data)
        while self.image_bytes > IMAGE_HISTORY_BYTES:
            oldest = next(iter(self.image_origins))
            self._forget_original(oldest)
        while len(self.image_cache) > IMAGE_THUMBNAIL_COUNT:
            oldest = next(iter(self.image_cache))
            widget, _ = self.image_cache[oldest]
            self._forget_original(oldest)
            self.image_cache.pop(oldest)
            widget.configure(image='', text='缩略图已释放')
            widget.thumbnail = None

    def _forget_original(self, key, *, notify=True):
        image = self.image_origins.pop(key, None)
        if image is not None:
            self.image_bytes -= len(image.data)
        if notify and key in self.image_cache:
            _, save = self.image_cache[key]
            if save.winfo_exists():
                save.configure(text='原图已释放', state='disabled')

    def _forget_image(self, key):
        self._forget_original(key, notify=False)
        self.image_cache.pop(key, None)

    def _save_image(self, pane, key):
        image = self.image_origins.get(key)
        if image is None:
            return
        path = filedialog.asksaveasfilename(parent=self.root, title='保存原图',
                                           initialfile='LC01_图片' + image.suffix,
                                           defaultextension=image.suffix,
                                           filetypes=((image.format, '*' + image.suffix),))
        if not path:
            return

        def write():
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(dir=Path(path).parent, delete=False, suffix='.tmp') as file:
                    temporary = Path(file.name)
                    file.write(image.data)
                os.replace(temporary, path)
                temporary = None
            except OSError as exc:
                self.events.put(('image_save_notice', dict(pane=pane, message=f'保存图片失败：{exc}')))
            else:
                self.events.put(('image_save_notice', dict(pane=pane, message='已保存原图', ok=True)))
            finally:
                if temporary is not None:
                    try:
                        temporary.unlink(missing_ok=True)
                    except OSError:
                        pass

        threading.Thread(target=write, daemon=True).start()

    def _wheel(self, event):
        pane = self.current
        if str(event.widget).startswith(str(pane.canvas)):
            pane.canvas.yview_scroll(-int(event.delta / 120) * 3, 'units')

    def _post_session_event(self, kind, **data):
        # Worker thread: never call Tk or wait for UI while holding a socket.
        if self.closing.is_set():
            return False
        if kind == 'image_progress':
            return True  # Composer only shows busy/idle, no need to queue every update.
        if kind == 'message' and data.get('image') is not None:
            if not self.image_slots.acquire(blocking=False):
                if not data['outgoing']:
                    session = data['session']
                    with self.image_overflow_lock:
                        if session not in self.image_overflow:
                            self.image_overflow.add(session)
                            self.events.put(('image_overflow', {'session': session}))
                    return False  # Reject before acknowledging delivery to the sender.
                data.update(text=data['text'] + '（本机预览暂未保留）', image=None, packet=b'')
        self.events.put((kind, data))
        return True

    def _release_session_event(self, kind, data):
        if kind == 'message' and data.get('image') is not None:
            self.image_slots.release()
        elif kind == 'image_overflow':
            with self.image_overflow_lock:
                self.image_overflow.discard(data['session'])

    def _poll(self):
        if self.closing.is_set():
            return
        for _ in range(80):
            try:
                kind, data = self.events.get_nowait()
            except queue.Empty:
                break
            try:
                self._handle(kind, data)
            finally:
                self._release_session_event(kind, data)
        self.root.after(40, self._poll)

    def _handle(self, kind, data):
        if data.get('generation', self.generation) != self.generation:
            if kind == 'incoming':
                data['connection'].close()
            elif kind == 'network_up':
                threading.Thread(target=data['service'].close, daemon=True).start()
            return
        session = data.get('session')
        pane = self.sessions.get(session)
        if session is not None and session not in self.sessions:
            return
        if kind == 'peer':
            self._discovered(data['key'], data['peer'])
        elif kind == 'network_up':
            self.network = data['service']
            addresses = tuple(f'{ip}:{self.network.port}' for ip in self.network.addresses)
            self.local.set('正在接听新会话')
            serial = self.settings.port
            self.local_mode.set(f'本机串口：{serial}' if serial else '本机串口未配置')
            self._show_addresses(addresses)
            self.applying = False
            self._sync_sidebar()
            self._render_peers()
        elif kind == 'network_error':
            self.local.set('局域网启动失败 · ' + data['message'])
            self.applying = False
            self._buttons()
        elif kind == 'incoming':
            self._begin(incoming=data['connection'])
        elif kind == 'progress':
            if data['message'].startswith('双方已确认会话指纹'):
                pane.connection.set('正在建立 TLS 1.3')
            pane._line(data['message'], parent=pane.handshake_log)
        elif kind == 'invite':
            self._invite(session, data)
        elif kind == 'fingerprint':
            pane.connection.set('等待身份确认')
            pane._show_prompt('fingerprint', '核对会话指纹', data['value'], '指纹一致')
            self._render_peers()
        elif kind == 'ready':
            pane.traffic_cipher = TRAFFIC_CIPHERS.get(data['cipher'], data['cipher'])
            pane.connection.set('安全会话已建立')
            pane._summarize_handshake()
            pane._buttons()
            self._render_peers()
            if self.current is pane:
                self._sync_sidebar()
                pane.text.focus_set()
        elif kind == 'image_save_notice':
            target = data['pane']
            if target.frame.winfo_exists():
                target._line(data['message'], error=not data.get('ok'))
        elif kind == 'image_error':
            pane._line(data['message'], error=True)
            pane._update_image_send()
        elif kind == 'image_overflow':
            pane._line('图片显示队列已满，已拒收此图片，请稍后重发。', error=True)
        elif kind == 'message':
            pane._message(**data)
            pane._update_image_send()
            if not data['outgoing'] and not pane.unread and not self._is_viewing(pane):
                pane.unread = True
                self._render_peers()
        elif kind == 'ended':
            self.sessions.pop(session)
            if pane is not None:
                pane.session = None
                pane._hide_prompt()
                pane.connection.set('会话失败' if data['failed'] else '已断开')
                pane.traffic_cipher = '未连接'
                pane._line(data['reason'], error=data['failed'])
                pane._buttons()
                if self.current is pane:
                    self._sync_sidebar()
            elif data['failed'] and data['reason'] != '本端拒绝或未接听':
                self.local.set('未建立会话 · ' + data['reason'])
            self._render_peers()

    def close(self):
        if self.closing.is_set():
            return
        self.closing.set()
        for session, pane in self.sessions.items():
            session.close()
            if pane is not None:
                pane.connection.set('正在关闭会话')
                pane._buttons()
        self._buttons()
        self._finish_close()

    def _finish_close(self):
        if any(session.worker.is_alive() for session in self.sessions):
            self.root.after(60, self._finish_close)
            return
        if self.network:
            self.network.close()
        while not self.events.empty():
            kind, data = self.events.get_nowait()
            self._release_session_event(kind, data)
            if kind == 'incoming':
                data['connection'].close()
            elif kind == 'network_up':
                data['service'].close()
        self.root.destroy()
