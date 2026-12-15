"""Synchronous Windows UART and WCH GPIO on the same CH9102F handle."""
from __future__ import annotations

import ctypes
import math
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path


CH9102_USB_ID = (0x1A86, 0x55D4)
CH9102F = 0x50
GPIO4 = 4
LC01_BOOT_WAIT_MS = 100


@dataclass(frozen=True)
class ResetTiming:
    high_ms: int = 20

    def __post_init__(self):
        if type(self.high_ms) is not int or not 1 <= self.high_ms <= 60_000:
            raise ValueError('复位持续时间须为 1～60000 毫秒的整数')


class _ChipProperty(ctypes.Structure):
    """ChipPropertyS from WCH CH343PT.H."""

    _fields_ = [
        ('ChipType', ctypes.c_uint8),
        ('ChipTypeStr', ctypes.c_char * 32),
        ('FwVerStr', ctypes.c_char * 32),
        ('GpioCount', ctypes.c_uint8),
        ('IsEmbbedEeprom', ctypes.c_int32),
        ('IsSupportMcuBootCtrl', ctypes.c_int32),
        ('ManufacturerString', ctypes.c_char * 64),
        ('ProductString', ctypes.c_char * 64),
        ('bcdDevice', ctypes.c_uint16),
        ('PortIndex', ctypes.c_uint8),
        ('IsSupportGPIOInit', ctypes.c_int32),
        ('PortName', ctypes.c_char * 32),
        ('ResvD', ctypes.c_uint32 * 8),
    ]


def _load_sdk():
    name = 'CH343PTA64.dll' if ctypes.sizeof(ctypes.c_void_p) == 8 else 'CH343PT.dll'
    try:
        sdk = ctypes.WinDLL(str(Path(os.environ['SystemRoot']) / 'System32' / name))
        for symbol, words in (('CH343PT_GetChipProperty', 0),
                              ('CH910x_GpioConfig', 3), ('CH910x_GpioSet', 2)):
            function = getattr(sdk, symbol)
            function.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ChipProperty)] + [ctypes.c_uint32] * words
            function.restype = ctypes.c_uint8
    except (OSError, AttributeError) as exc:
        raise OSError(f'无法加载沁恒 GPIO SDK {name}，请安装支持 GPIO 的 CH343SER 厂商驱动') from exc
    return sdk


class CH9102Port:
    """A blocking COM handle used by the Demo's serial worker."""

    def __init__(self, port, baudrate, timeout, write_timeout):
        self.port = port.strip().upper()
        if not re.fullmatch(r'COM[1-9][0-9]*', self.port):
            raise ValueError(f'无效 COM 端口：{port}')
        self.timeout = timeout
        self.write_timeout = write_timeout
        self._timeouts = None
        self._outputs = set()
        self._property = _ChipProperty()
        if sys.platform != 'win32':
            raise OSError('CH9102F 真实硬件模式需要 Windows')

        # Reuse the Win32 ctypes declarations. No pySerial Serial object is opened.
        from serial import win32
        self._api = win32
        self._sdk = _load_sdk()
        self._handle = self._api.CreateFile(
            '\\\\.\\' + self.port, win32.GENERIC_READ | win32.GENERIC_WRITE,
            0, None, win32.OPEN_EXISTING, win32.FILE_ATTRIBUTE_NORMAL, None)
        if self._handle in (None, win32.INVALID_HANDLE_VALUE):
            raise self._win_error('打开同步串口')
        try:
            chip = self._sdk.CH343PT_GetChipProperty(self._handle, ctypes.byref(self._property))
            if chip != CH9102F or self._property.ChipType != CH9102F or self._property.GpioCount < 5:
                raise OSError(f'{self.port} 无法确认支持 GPIO4 的 CH9102F（型号 0x{chip:02X}），请检查端口和沁恒 VCP 驱动')
            self._configure_uart(baudrate)
            self.clear_buffers()
        except BaseException:
            self.close()
            raise

    @property
    def is_open(self):
        return self._handle is not None

    def _win_error(self, operation):
        code = self._api.GetLastError()
        return OSError(f'{self.port} {operation}失败：{ctypes.FormatError(code).strip()} (Win32 {code})')

    def _check(self, succeeded, operation):
        if not succeeded:
            raise self._win_error(operation)

    def _configure_uart(self, baudrate):
        api = self._api
        dcb = api.DCB()
        dcb.DCBlength = ctypes.sizeof(dcb)
        self._check(api.GetCommState(self._handle, ctypes.byref(dcb)), '读取 UART 配置')
        dcb.BaudRate = baudrate
        dcb.ByteSize = 8
        dcb.Parity = api.NOPARITY
        dcb.StopBits = api.ONESTOPBIT
        dcb.fBinary = 1
        dcb.fParity = dcb.fNull = dcb.fErrorChar = dcb.fAbortOnError = 0
        dcb.fOutxCtsFlow = dcb.fOutxDsrFlow = dcb.fDsrSensitivity = dcb.fOutX = dcb.fInX = 0
        dcb.fRtsControl = api.RTS_CONTROL_DISABLE
        dcb.fDtrControl = api.DTR_CONTROL_DISABLE
        self._check(api.SetCommState(self._handle, ctypes.byref(dcb)), '设置 UART 配置')
        self._apply_timeouts()

    def _apply_timeouts(self):
        api = self._api
        read_ms = min(api.MAXDWORD - 1, math.ceil(self.timeout * 1000))
        write_ms = min(api.MAXDWORD - 1, math.ceil(self.write_timeout * 1000))
        if (read_ms, write_ms) != self._timeouts:
            timeouts = api.COMMTIMEOUTS(api.MAXDWORD, api.MAXDWORD, read_ms, 0, write_ms)
            self._check(api.SetCommTimeouts(self._handle, ctypes.byref(timeouts)), '设置 UART 超时')
            self._timeouts = (read_ms, write_ms)

    def clear_buffers(self):
        api = self._api
        self._check(api.PurgeComm(self._handle, api.PURGE_RXCLEAR | api.PURGE_TXCLEAR), '清空 UART 缓冲')

    def _queues(self):
        api = self._api
        flags, status = api.DWORD(), api.COMSTAT()
        self._check(api.ClearCommError(self._handle, ctypes.byref(flags), ctypes.byref(status)), '查询 UART 状态')
        if flags.value:
            raise OSError(f'{self.port} UART 错误标志 0x{flags.value:08X}')
        return status

    @property
    def in_waiting(self):
        return self._queues().cbInQue

    @property
    def out_waiting(self):
        return self._queues().cbOutQue

    def read(self, size):
        if not size:
            return b''
        self._apply_timeouts()
        data, count = ctypes.create_string_buffer(size), self._api.DWORD()
        self._check(self._api.ReadFile(self._handle, data, size, ctypes.byref(count), None), '读取 UART')
        return data.raw[:count.value]

    def write(self, data):
        if not data:
            return 0
        self._apply_timeouts()
        count = self._api.DWORD()
        self._check(self._api.WriteFile(self._handle, data, len(data), ctypes.byref(count), None), '写入 UART')
        return count.value

    def _gpio(self, function, *words):
        status = function(self._handle, ctypes.byref(self._property), *words)
        if status:
            raise OSError(f'{self.port} {function.__name__} 失败：WCH 0x{status:02X}')

    def set_gpio(self, pin, high):
        if type(pin) is not int or not 0 <= pin < 5 or type(high) is not bool:
            raise ValueError('GPIO 必须为 0～4，输出电平须为布尔值')
        mask = 1 << pin
        if pin not in self._outputs:
            self._gpio(self._sdk.CH910x_GpioConfig, mask, mask, mask)
            self._outputs.add(pin)
        self._gpio(self._sdk.CH910x_GpioSet, mask, mask if high else 0)

    def reset(self, pin, timing):
        try:
            self.set_gpio(pin, False)
            self.set_gpio(pin, True)
            time.sleep(timing.high_ms / 1000)
        finally:
            self.set_gpio(pin, False)

    def close(self):
        if self.is_open:
            handle, self._handle = self._handle, None
            self._check(self._api.CloseHandle(handle), '关闭 UART')
