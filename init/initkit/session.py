# SPDX-License-Identifier: MIT
"""One tool run: host checks, the console, two TFTP servers and the run log."""
import argparse
import contextlib
import os
import re
import shutil
import socket
import subprocess
import sys

try:
    import fcntl
    import termios
except ImportError:                             # Windows has neither; CreateFile is exclusive
    fcntl = termios = None

from . import tftp, uart
from .console import StepFailed
from .log import RunLog


class Session:
    def __init__(self, settings, log, console, served, servers=()):
        self.settings = settings
        self.log = log
        self.console = console
        # Files placed here are served to both U-Boots; uploads land here too.
        self.served = served
        self.servers = tuple(servers)

    def wait_for_tftp(self, name=None, timeout=45.0):
        """Ensure the TFTP server(s) have bound (waits if the NIC only came up at power-on)."""
        targets = [s for s in self.servers if name is None or s.name == name]
        for server in targets:
            if not server._ready.is_set():
                print(f'  waiting for {server.address}:{server.port} ({server.name}) '
                      f'on the Ethernet link (up to {timeout:.0f} s)...', flush=True)
            try:
                server.wait_ready(timeout=timeout)
            except SystemExit as exc:
                raise StepFailed(
                    f'{exc} — verify the Ethernet cable to lan3 and {_host_ip_hint(server.address)}'
                ) from None


def local_interface(address):
    """The host interface holding `address` (or `address` when verified by bind), or None."""
    if shutil.which('ip'):
        listing = subprocess.run(['ip', '-brief', 'address'], capture_output=True,
                                 text=True).stdout
        for line in listing.splitlines():
            fields = line.split()
            if any(field.split('/')[0] == address for field in fields[2:]):
                return fields[0]
        return None
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind((address, 0))
    except OSError:
        return None
    finally:
        probe.close()
    return address


_USB_SERIAL_TOKENS = (
    'usb', 'ftdi', 'cp210', 'ch34', 'ch910', 'pl2303', 'prolific',
    'slab', 'silab', 'acm', 'vcp', 'wch',
)
_COM_PORT_RE = re.compile(r'^(?:\\\\\.\\)?com(\d+)$', re.IGNORECASE)
_TRAILING_NUM_RE = re.compile(r'^(.*?)(\d+)$')


def _normalize_port_device(device):
    """Canonicalize Windows COM port casing (`com10` -> `COM10`, `\\\\.\\com10` -> `\\\\.\\COM10`)."""
    text = str(device).strip()
    m = _COM_PORT_RE.match(text)
    if m:
        prefix = '\\\\.\\' if text.startswith('\\\\.\\') else ''
        return f'{prefix}COM{m.group(1)}'
    return text


def _port_dedup_key(device):
    """Case-insensitive dedup key for Windows COM ports (treats `COM10` and `\\\\.\\COM10` as same)."""
    text = str(device).strip()
    m = _COM_PORT_RE.match(text)
    if m:
        return f'com{int(m.group(1))}'
    return text


def _port_sort_key(device):
    """Natural sort key: COM3 before COM10, /dev/ttyUSB2 before /dev/ttyUSB10."""
    text = str(device).strip()
    m = _COM_PORT_RE.match(text)
    if m:
        return (0, 'COM', int(m.group(1)), text.lower())
    m_num = _TRAILING_NUM_RE.match(text)
    if m_num:
        return (1, m_num.group(1).lower(), int(m_num.group(2)), text.lower())
    return (2, text.lower(), 0, text.lower())


def _is_usb_serial(device, desc='', hwid='', vid=None):
    if vid is not None:
        return True
    blob = f'{device} {desc} {hwid}'.lower()
    return any(tok in blob for tok in _USB_SERIAL_TOKENS)


def _winreg_ports():
    """Fallback Windows serial enumeration via stdlib `winreg` (`HARDWARE\\DEVICEMAP\\SERIALCOMM`)."""
    if sys.platform != 'win32' and os.name != 'nt':
        return []
    try:
        import winreg
    except ImportError:
        return []

    found = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DEVICEMAP\SERIALCOMM') as key:
            idx = 0
            while True:
                try:
                    kernel_name, com_val, _ = winreg.EnumValue(key, idx)
                except OSError:
                    break
                idx += 1
                if not com_val:
                    continue
                device = _normalize_port_device(com_val)
                klow = str(kernel_name or '').lower()
                if 'silab' in klow or 'cp210' in klow:
                    desc = 'Silicon Labs USB-UART'
                elif 'ch34' in klow or 'ch910' in klow or 'wch' in klow:
                    desc = 'WCH CH34x USB-UART'
                elif 'prolific' in klow or 'pl2303' in klow:
                    desc = 'Prolific USB-UART'
                elif 'vcp' in klow or 'ftdi' in klow:
                    desc = 'FTDI / VCP USB-UART'
                elif 'usb' in klow:
                    desc = 'USB Serial Device'
                else:
                    desc = str(kernel_name).rsplit('\\', 1)[-1] or 'Serial Port'
                is_usb = _is_usb_serial(device, f'{desc} {kernel_name}')
                found.append((device, desc, is_usb))
    except OSError:
        return []
    return found


def available_ports():
    """Detected serial ports as [(device, description, is_usb)], naturally sorted."""
    seen = {}

    try:
        from serial.tools import list_ports
    except ImportError:
        list_ports = None

    if list_ports is not None:
        try:
            for info in list_ports.comports():
                device = _normalize_port_device(info.device)
                desc = info.description or ''
                hwid = info.hwid or ''
                is_usb = _is_usb_serial(device, desc, hwid, getattr(info, 'vid', None))
                seen[_port_dedup_key(device)] = (device, desc, is_usb)
        except Exception:
            pass

    if sys.platform == 'win32' or os.name == 'nt':
        for device, desc, is_usb in _winreg_ports():
            key = _port_dedup_key(device)
            if key not in seen:
                seen[key] = (device, desc, is_usb)
            elif is_usb and not seen[key][2]:
                prev_dev, prev_desc, _ = seen[key]
                seen[key] = (prev_dev, prev_desc or desc, True)

    return sorted(seen.values(), key=lambda item: (not item[2], _port_sort_key(item[0])))


def format_ports(ports=None):
    """Human-readable summary of detected serial ports."""
    ports = available_ports() if ports is None else ports
    if not ports:
        return 'none detected'
    return ', '.join(f'{dev} ({desc})' if desc and desc != 'n/a' else dev
                     for dev, desc, _ in ports)


def resolve_uart(device, ports=None):
    """Resolve `device` ('auto' picks a single USB serial adapter); returns (device, error)."""
    if device != 'auto':
        return _normalize_port_device(device), None
    ports = available_ports() if ports is None else ports
    usb = [p for p in ports if p[2]]
    candidates = usb or ports
    if len(candidates) == 1:
        return candidates[0][0], None
    if not candidates:
        return None, 'no serial ports detected; connect a 3.3 V USB-UART adapter or pass --uart'
    return None, (f'multiple serial ports detected; choose one with --uart: '
                  f'{format_ports(candidates)}')


def port_free(address, port):
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind((address, port))
    except OSError as error:
        return error.strerror or str(error)
    finally:
        probe.close()
    return None


def uart_free(device):
    """None when the console can be opened exclusively, else the reason."""
    import serial
    try:
        port = serial.Serial(port=None, baudrate=115200, timeout=0, exclusive=True)
        port.dtr = port.rts = False
        port.port = device
        port.open()
    except Exception as error:      # pyserial raises several unrelated types
        return str(error)
    try:
        if fcntl is not None and termios is not None and hasattr(termios, 'TIOCNXCL'):
            # pyserial set TIOCEXCL; clear it so the real open is not refused.
            fcntl.ioctl(port.fileno(), termios.TIOCNXCL)
    finally:
        port.close()
    return None


def _host_ip_hint(address):
    if sys.platform == 'darwin':
        return f'assign {address}/24 to the Ethernet adapter (e.g. sudo ifconfig enX {address} netmask 255.255.255.0 up)'
    if sys.platform == 'win32':
        return f'set static IPv4 {address} / subnet mask 255.255.255.0 on the Ethernet adapter cabled to lan3'
    return 'see docs/quickstart.md, "Host Network Setup"'


def preflight(settings, network=True):
    """Check the host before the operator is asked to touch the unit.

    Returns True when `settings.host_ip` is not active yet (normal on Windows,
    macOS, and NetworkManager hosts while the unit is powered off and the NIC has
    no link carrier), signalling `open_session()` to defer TFTP bind until link up.
    """
    problems = []
    defer_network = False
    if network:
        if local_interface(settings.host_ip) is None:
            defer_network = True
            print(f'note: {settings.host_ip} is not active yet (normal while the unit is '
                  f'powered off); TFTP will bind once the Ethernet link comes up '
                  f'({_host_ip_hint(settings.host_ip)})', flush=True)
        else:
            ports = [('transfer', settings.transfer_port)]
            if settings.stock_transport == 'tftp':
                ports.insert(0, ('stock', settings.stock_port))
            for name, port in ports:
                reason = port_free(settings.host_ip, port)
                if reason:
                    problems.append(f'cannot listen on {settings.host_ip}:{port} ({name}): {reason}')
    resolved, reason = resolve_uart(settings.uart)
    if reason:
        problems.append(reason)
    else:
        settings.uart = resolved
        reason = uart_free(settings.uart)
        if reason:
            detected = available_ports()
            hint = f' (available: {format_ports(detected)})' if detected else ''
            problems.append(f'cannot open the console {settings.uart}: {reason}{hint}')
    if problems:
        raise SystemExit('host check failed:\n  ' + '\n  '.join(problems))
    return defer_network


@contextlib.contextmanager
def open_session(settings, tool, write=False, passive=False):
    """Run log, console and (unless passive) the stock and transfer TFTP servers.

    `write` lets the console transmit NAND and environment writes; without it,
    the console refuses them.
    """
    defer_bind = preflight(settings, network=not passive)
    log = RunLog(settings.data_dir, tool)
    served = log.dir / 'served'
    served.mkdir()
    servers = []
    if not passive:
        servers = [
            tftp.ServerThread(served, settings.host_ip, settings.transfer_port,
                              allow_write=True, timeout=5.0, retries=5,
                              name='tftp-transfer', defer_bind=defer_bind,
                              log=lambda line: log.event('tftp', line=line)),
        ]
        if settings.stock_transport == 'tftp':
            # Stock's budget-limited TFTP client needs a fast, retransmitting server.
            # With the serial transport nothing listens for stock at all.
            servers.insert(0, tftp.ServerThread(
                served, settings.host_ip, settings.stock_port, timeout=1.0, retries=30,
                priority=True, name='tftp-stock', defer_bind=defer_bind,
                log=lambda line: log.event('tftp', line=line)))
    console = uart.ConsoleSession(settings.uart, log.dir, log.event, passive=passive,
                                  allow_mutating=write)
    print(f'{tool}: run log in {log.dir}')
    try:
        for server in servers:
            server.start()
        console.open()
        yield Session(settings, log, console, served, servers=servers)
    finally:
        console.close()
        for server in servers:
            server.stop()
        log.close()


def settings_from(args):
    """The connection settings of a parsed command line."""
    return argparse.Namespace(uart=args.uart, host_ip=args.host_ip,
                              device_ip=args.device_ip, stock_port=args.stock_port,
                              stock_transport=args.stock_transport,
                              transfer_port=args.transfer_port,
                              data_dir=args.data_dir.expanduser())
