import ctypes
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from lc01_demo.device.ch9102 import CH9102Port, ResetTiming
from lc01_demo.device.port_discovery import PortSelection


@unittest.skipUnless(sys.platform == 'win32', 'Win32 ctypes bindings')
class CH9102PortTests(unittest.TestCase):
    def setUp(self):
        from serial import win32
        self.win32 = win32
        self.handle = 0x1234
        self.sdk = SimpleNamespace(
            CH343PT_GetChipProperty=self.get_property,
            CH910x_GpioConfig=Mock(return_value=0, __name__='CH910x_GpioConfig'),
            CH910x_GpioSet=Mock(return_value=0, __name__='CH910x_GpioSet'),
        )
        sdk_patch = patch('lc01_demo.device.ch9102._load_sdk', return_value=self.sdk)
        sdk_patch.start()
        self.addCleanup(sdk_patch.stop)
        win_patch = patch.multiple(
            win32, CreateFile=Mock(return_value=self.handle), GetCommState=Mock(return_value=1),
            SetCommState=Mock(return_value=1), SetCommTimeouts=Mock(return_value=1),
            PurgeComm=Mock(return_value=1), CloseHandle=Mock(return_value=1),
            ReadFile=Mock(side_effect=self.read), WriteFile=Mock(side_effect=self.write),
        )
        win_patch.start()
        self.addCleanup(win_patch.stop)

    def get_property(self, handle, prop):
        self.assertEqual(handle, self.handle)
        prop._obj.ChipType, prop._obj.GpioCount = 0x50, 5
        return 0x50

    @staticmethod
    def read(handle, data, size, count, overlapped):
        ctypes.memmove(data, b'\x00\xff', 2)
        count._obj.value = 2
        return 1

    @staticmethod
    def write(handle, data, size, count, overlapped):
        count._obj.value = size
        return 1

    def open_port(self):
        port = CH9102Port('COM12', 38580, 0.2, 20)
        self.addCleanup(port.close)
        return port

    def test_synchronous_handle_used_for_uart_and_reset(self):
        port = self.open_port()
        api = self.win32
        api.CreateFile.assert_called_once_with(
            '\\\\.\\COM12', api.GENERIC_READ | api.GENERIC_WRITE, 0,
            None, api.OPEN_EXISTING, api.FILE_ATTRIBUTE_NORMAL, None)
        dcb = api.SetCommState.call_args.args[1]._obj
        self.assertEqual((dcb.BaudRate, dcb.ByteSize, dcb.fOutxCtsFlow), (38580, 8, 0))
        self.assertEqual(port.write(b'\x01\x00'), 2)
        self.assertEqual(port.read(4), b'\x00\xff')
        for function in (api.ReadFile, api.WriteFile):
            self.assertEqual(function.call_args.args[0], self.handle)
            self.assertIsNone(function.call_args.args[-1])
        with patch('lc01_demo.device.ch9102.time.sleep') as pause:
            port.reset(4, ResetTiming(29))
        pause.assert_called_once_with(0.029)
        self.assertEqual(self.sdk.CH910x_GpioConfig.call_args.args[2:], (16, 16, 16))
        self.assertEqual([args.args[0] for args in self.sdk.CH910x_GpioSet.call_args_list], [self.handle] * 3)
        self.assertEqual([args.args[2:] for args in self.sdk.CH910x_GpioSet.call_args_list],
                         [(16, 0), (16, 16), (16, 0)])
        self.assertTrue(port.is_open)
        api.CloseHandle.assert_not_called()

    def test_release_is_attempted_after_failed_high(self):
        port = self.open_port()
        self.sdk.CH910x_GpioSet.side_effect = [0, 3, 0]
        with patch('lc01_demo.device.ch9102.time.sleep'), self.assertRaises(OSError):
            port.reset(4, ResetTiming())
        self.assertEqual(self.sdk.CH910x_GpioSet.call_args.args[2:], (16, 0))

    def test_non_ch9102f_is_rejected_before_gpio_and_handle_is_closed(self):
        self.sdk.CH343PT_GetChipProperty = lambda *args: 0x51
        with self.assertRaisesRegex(OSError, 'CH9102F'):
            CH9102Port('COM12', 38580, 0.2, 20)
        self.win32.CloseHandle.assert_called_once_with(self.handle)
        self.sdk.CH910x_GpioConfig.assert_not_called()


class PortSelectionTests(unittest.TestCase):
    @staticmethod
    def candidate(com, serial_number):
        return SimpleNamespace(device=com, vid=0x1A86, pid=0x55D4, serial_number=serial_number)

    def test_ignores_unidentified_and_ambiguous_ports(self):
        selection = PortSelection()
        self.assertEqual(selection.match([SimpleNamespace(device='COM1')], ('', '')), ('', ''))
        ports = [self.candidate(f'COM{i}', str(i)) for i in (5, 6, 7)]
        self.assertEqual(selection.match(ports, ('', '')), ('', ''))
        self.assertEqual(selection.match(ports[:2], ('', '')), ('COM5', 'COM6'))
        ports[0].device, ports[1].device = 'COM9', 'COM8'
        self.assertEqual(selection.match(ports[:2], ('COM5', 'COM6')), ('COM9', 'COM8'))
        self.assertEqual(selection.match(ports[1:2], ('COM9', 'COM8')), ('', 'COM8'))
