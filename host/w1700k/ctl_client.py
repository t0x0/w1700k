# SPDX-License-Identifier: MIT
"""Persistent TCP JSON-line client for the opt-in authenticated unit control socket (T2-18).

Connects to w1700k-hubd's opt-in ctld listener (default TCP :7703), authenticates once
with a bearer token, and executes whitelisted low-latency (<2 ms RTT) RF/status commands
(`ping`, `status`, `tune`, `gain`, `filter`, `rate`) without SSH ControlMaster overhead.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
import socket

DEFAULT_PORT = 7703
LINE_MAX = 4096
FILTER_CHOICES = (20, 40, 80, 160, 320)
RATE_CHOICES = (40, 80, 160, 320)


class CtlClientError(RuntimeError):
    """Error returned by or encountered while talking to w1700k-ctld."""


class CtlAuthError(CtlClientError):
    """Bearer token rejected by w1700k-ctld."""


class _CtlIoError(CtlClientError):
    """Internal marker for recoverable socket I/O / peer-EOF errors."""


def load_token_file(path: str | Path) -> str:
    """Read the first line of a bearer token file without echoing its contents on error."""
    p = Path(path).expanduser()
    try:
        raw = p.read_text(encoding='utf-8')
    except OSError as exc:
        raise CtlClientError(f'cannot read ctl token file {p}: {exc.strerror or exc}') from exc
    line = raw.splitlines()[0].strip() if raw.splitlines() else ''
    if len(line) < 16 or len(line) > 128:
        raise CtlClientError(f'invalid ctl token length in {p} (expected 16..128 chars)')
    return line


class CtlClient:
    """Persistent authenticated TCP JSON-line client for w1700k-ctld."""

    def __init__(
        self,
        host: str,
        port: int = DEFAULT_PORT,
        token: str | None = None,
        *,
        token_file: str | Path | None = None,
        timeout: float = 5.0,
    ):
        if token is None and token_file is not None:
            token = load_token_file(token_file)
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError('port must be an integer in 1..65535')
        self.host = str(host)
        self.port = port
        self._token = '' if token is None else str(token)
        self.timeout = float(timeout)
        self._sock: socket.socket | None = None
        self._buf = bytearray()
        self._authed = False

    def __repr__(self) -> str:
        return f'CtlClient(host={self.host!r}, port={self.port}, connected={self._sock is not None})'

    def __enter__(self) -> 'CtlClient':
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._buf.clear()
        self._authed = False

    def _send_and_recv(self, payload: dict) -> dict:
        if self._sock is None:
            raise _CtlIoError('not connected')
        wire = (json.dumps(payload, separators=(',', ':')) + '\n').encode('utf-8')
        if len(wire) > LINE_MAX:
            raise CtlClientError('request exceeds 4 KiB line limit')
        try:
            self._sock.sendall(wire)
            while True:
                nl = self._buf.find(b'\n')
                if nl >= 0:
                    line = bytes(self._buf[:nl])
                    del self._buf[:nl + 1]
                    break
                if len(self._buf) > LINE_MAX * 2:
                    self.close()
                    raise _CtlIoError('response line exceeded limit')
                chunk = self._sock.recv(4096)
                if not chunk:
                    self.close()
                    raise _CtlIoError('connection closed by unit')
                self._buf.extend(chunk)
        except OSError as exc:
            self.close()
            raise _CtlIoError(f'control socket I/O error: {exc}') from exc
        try:
            resp = json.loads(line.decode('utf-8'))
        except (UnicodeDecodeError, ValueError) as exc:
            self.close()
            raise CtlClientError(f'malformed JSON response from unit: {exc}') from exc
        if not isinstance(resp, dict):
            raise CtlClientError('expected JSON object response')
        return resp

    def connect(self) -> None:
        if self._sock is not None and self._authed:
            return
        self.close()
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.settimeout(self.timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as exc:
            raise CtlClientError(f'cannot connect to {self.host}:{self.port}: {exc}') from exc
        self._sock = sock
        resp = self._send_and_recv({'op': 'auth', 'token': self._token})
        if not resp.get('ok'):
            err = resp.get('error', 'auth_failed')
            self.close()
            if err == 'unauthorized':
                raise CtlAuthError('authentication rejected by unit control socket')
            raise CtlClientError(f'control socket auth failed: {err}')
        self._authed = True

    def request(self, op: str, **params) -> dict:
        """Send one authenticated operation; reconnects once if an idle session was closed."""
        payload = {'op': op, **params}
        for attempt in range(2):
            if self._sock is None or not self._authed:
                self.connect()
            try:
                resp = self._send_and_recv(payload)
            except _CtlIoError:
                if attempt == 0:
                    continue
                raise
            if not resp.get('ok'):
                err = resp.get('error', 'error')
                detail = resp.get('detail')
                if err == 'unauthorized':
                    self.close()
                    raise CtlAuthError('unauthorized')
                msg = f'{op} failed: {err}' + (f' ({detail})' if detail else '')
                raise CtlClientError(msg)
            return resp
        raise CtlClientError(f'{op} failed after reconnect')

    def ping(self) -> dict:
        return self.request('ping')

    def status(self, band: int | None = None) -> dict:
        if band is not None:
            if type(band) is not int or band not in (0, 1, 2):
                raise ValueError('band must be 0, 1, or 2')
            return self.request('status', band=band)
        return self.request('status')

    def tune(self, band: int, freq_mhz: float | None = None, *, freq_hz: int | None = None) -> dict:
        if type(band) is not int or band not in (0, 1, 2):
            raise ValueError('band must be 0, 1, or 2')
        if freq_hz is not None:
            if type(freq_hz) is not int or freq_hz <= 0:
                raise ValueError('freq_hz must be a positive integer')
            return self.request('tune', band=band, freq_hz=freq_hz)
        if freq_mhz is None or isinstance(freq_mhz, bool) or not math.isfinite(float(freq_mhz)):
            raise ValueError('freq_mhz must be a finite number')
        return self.request('tune', band=band, freq_mhz=float(freq_mhz))

    def gain(self, band: int, lna: int | None = None, lpf: int | None = None, *, chain: int | None = None) -> dict:
        if type(band) is not int or band not in (0, 1, 2):
            raise ValueError('band must be 0, 1, or 2')
        extra = {}
        if chain is not None:
            if type(chain) is not int or not 0 <= chain <= 4:
                raise ValueError('chain must be an integer in 0..4')
            extra['chain'] = chain
        if lna is None and lpf is None:
            return self.request('gain', band=band, agc=True, **extra)
        if type(lna) is not int or type(lpf) is not int or not (0 <= lna <= 4 and 0 <= lpf <= 9):
            raise ValueError('gain requires both lna (0..4) and lpf (0..9), or both None for AGC')
        return self.request('gain', band=band, lna=lna, lpf=lpf, **extra)

    def filter(self, band: int, mhz: int) -> dict:
        if type(band) is not int or band not in (0, 1, 2):
            raise ValueError('band must be 0, 1, or 2')
        if type(mhz) is not int or mhz not in FILTER_CHOICES:
            raise ValueError(f'filter mhz must be one of {FILTER_CHOICES}')
        return self.request('filter', band=band, mhz=mhz)

    def rate(self, band: int, msps: int) -> dict:
        if type(band) is not int or band not in (0, 1, 2):
            raise ValueError('band must be 0, 1, or 2')
        if type(msps) is not int or msps not in RATE_CHOICES:
            raise ValueError(f'rate msps must be one of {RATE_CHOICES}')
        return self.request('rate', band=band, msps=msps)
