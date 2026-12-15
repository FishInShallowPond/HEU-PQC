"""Match Windows COM assignments without opening a serial port."""
from __future__ import annotations

from collections import Counter

from lc01_demo.device.ch9102 import CH9102_USB_ID


def connected_ports():
    from serial.tools import list_ports
    return sorted(list_ports.comports(), key=lambda port: port.device.upper())


class PortSelection:
    """Remember automatically matched devices and respect editable COM fields."""

    def __init__(self):
        self._last = ['', '']
        self._keys = [None, None]
        self._manual = [False, False]

    def manual(self, index, value):
        value = value.strip().upper()
        self._manual[index] = bool(value)
        self._keys[index] = None
        self._last[index] = value

    def match(self, ports, entries):
        candidates = [
            port for port in ports
            if (getattr(port, 'vid', None), getattr(port, 'pid', None)) == CH9102_USB_ID
        ]
        serials = Counter(getattr(port, 'serial_number', None) for port in candidates)
        locations = Counter(getattr(port, 'location', None) for port in candidates)
        devices = {}
        for port in candidates:
            serial_number = getattr(port, 'serial_number', None)
            location = getattr(port, 'location', None)
            if serial_number and serials[serial_number] == 1:
                key = ('serial', serial_number)
            elif location and locations[location] == 1:
                key = ('location', location)
            else:
                key = ('COM', port.device.upper())
            devices[key] = port.device.upper()

        current = [entry.strip().upper() for entry in entries]
        for index, value in enumerate(current):
            if value != self._last[index]:
                self.manual(index, value)

        selected = [value if manual else '' for value, manual in zip(current, self._manual)]
        reserved = set(selected) - {''}
        for index, key in enumerate(self._keys):
            value = devices.get(key)
            if value in reserved:
                self._keys[index] = None
            elif value is not None:
                selected[index] = value
                reserved.add(value)

        open_slots = [
            index for index in range(2)
            if not self._manual[index] and self._keys[index] is None
        ]
        available = [(key, value) for key, value in devices.items() if value not in reserved]
        if len(available) <= len(open_slots):
            for index, (key, value) in zip(open_slots, available):
                self._keys[index] = key
                selected[index] = value

        self._last = selected
        return tuple(selected)
