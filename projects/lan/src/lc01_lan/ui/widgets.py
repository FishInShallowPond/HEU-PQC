"""Chat bubble and shared Tk controls."""

import tkinter as tk

from lc01_lan.ui.theme import CHAT, FONT, INK, WHITE


class MessageBubble(tk.Canvas):
    def __init__(self, parent, color):
        super().__init__(parent, bg=CHAT, highlightthickness=0, borderwidth=0, width=1, height=1)
        self.body = tk.Frame(self, bg=color)
        self.shape = self.create_polygon(0, 0, 1, 0, 0, 1, fill=color, outline='', smooth=True)
        self.create_window(13, 8, anchor='nw', window=self.body)
        self.body.bind('<Configure>', self._fit)

    def _fit(self, _event=None):
        width = self.body.winfo_reqwidth() + 26
        height = self.body.winfo_reqheight() + 16
        left, top, right, bottom, radius = 1, 1, width - 1, height - 1, 13
        self.coords(self.shape, (
            left + radius, top, right - radius, top, right, top, right, top + radius,
            right, bottom - radius, right, bottom, right - radius, bottom,
            left + radius, bottom, left, bottom, left, bottom - radius,
            left, top + radius, left, top,
        ))
        self.configure(width=width, height=height)


def sync_scrollbar(bar, start, end):
    bar.set(start, end)
    if float(start) == 0 and float(end) == 1:
        bar.grid_remove()
    else:
        bar.grid()


def label(parent, text='', *, variable=None, bg=WHITE, color=INK, size=10, bold=False, **kw):
    return tk.Label(parent, text=text, textvariable=variable, bg=bg, fg=color,
                    font=(FONT, size, 'bold' if bold else 'normal'), **kw)


def copy_with_feedback(root, button, content, label):
    root.clipboard_clear()
    root.clipboard_append(content)
    button.configure(text='已复制')
    button.after(1400, lambda: button.configure(text=label) if button.winfo_exists() else None)
