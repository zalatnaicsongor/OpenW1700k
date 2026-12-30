"""One-connection static gpsd fixture on an ephemeral loopback port."""
from __future__ import annotations

import datetime as dt
import json
import socket
import threading

UTC = dt.timezone.utc
NOW = dt.datetime(2000, 1, 1, 12, 0, tzinfo=UTC)  # fictional fixture clock
PROTOCOL_PORT = 2947  # normal gpsd port, never bound by this fixture
HOST = '127.0.0.1'
DEVICE = 'synthetic:static-receiver'
MARK = 'synthetic'
VERSION = {'class': 'VERSION', 'release': '3.26.1-test', 'rev': MARK,
           'proto_major': 3, 'proto_minor': 15}
WATCH_COMMAND = b'?WATCH={"enable":true,"json":true};'
WATCH_REPLY = {'class': 'WATCH', 'enable': True, 'json': True, 'nmea': False, 'raw': 0}
DEVICES = {'class': 'DEVICES', 'devices': [{'class': 'DEVICE', 'path': DEVICE}]}
MAX_FRAME, MAX_COMMAND, MAX_RECORDS = 10240, 80, 16
class ProtocolError(Exception):
    """Fixed reason only, never raw input or coordinates."""


def unique_members(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ProtocolError('DUPLICATE_MEMBER')
        obj[key] = value
    return obj


def reject_constant(_):
    raise ProtocolError('INVALID_NUMBER')


def load_json(raw):
    try:
        obj = json.loads(raw, object_pairs_hook=unique_members, parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError, TypeError):
        raise ProtocolError('INVALID_JSON') from None
    if not isinstance(obj, dict):
        raise ProtocolError('NOT_JSON_OBJECT')
    return obj


def json_line(obj):
    return json.dumps(obj, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\r\n'


def read_command(conn):
    buf = bytearray()
    while True:
        ch = conn.recv(1)
        if not ch:
            raise ProtocolError('INCOMPLETE_COMMAND')
        if not buf and ch in (b'\n', b'\r'):
            continue
        buf.extend(ch)
        if len(buf) > MAX_COMMAND or ch[0] < 32 or ch[0] > 126:
            raise ProtocolError('INVALID_COMMAND')
        if ch == b';':
            return bytes(buf)


def fixture_time(when):
    return when.isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def fixture_tpv(when, **changes):
    """Fixed invented position (not user's coordinates or real location input)."""
    obj = {'class': 'TPV', 'device': DEVICE, 'mode': 3, 'time': fixture_time(when),
           'lat': 0.000123, 'lon': 0.000234, 'altHAE': 50.0,
           'eph': 8.0, 'epx': 5.0, 'epy': 5.0, 'epv': 12.0, 'datum': 'WGS84'}
    obj.update(changes)
    return obj


class MockGpsd:
    """Bounded one-connection TCP fixture, no real daemons or device operations."""
    def __init__(self, records, port=0, version=None, watch=None, fragment=False):
        # Never bind normal service port, nor any non-loopback address.
        if type(port) is not int or (port != 0 and not 49152 <= port <= 65535):
            raise ValueError('choose ephemeral 0 or a high test port, never 2947')
        if not isinstance(records, list) or len(records) > MAX_RECORDS:
            raise ValueError('fixture records bounded')
        self.records = records
        self.version = VERSION if version is None else version
        self.watch = WATCH_REPLY if watch is None else watch
        self.fragment = fragment
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind((HOST, port))
            self.port = self.listener.getsockname()[1]
            if self.port == PROTOCOL_PORT:
                raise ValueError('production port forbidden')
            self.listener.listen(1)
            self.listener.settimeout(4.0)
        except BaseException:
            self.listener.close()
            raise
        self.result = 'NOT_STARTED'
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.thread.join(6.0)
        self.listener.close()
        self.thread.join(1.0)
        if self.thread.is_alive():
            raise ProtocolError('FIXTURE_DID_NOT_STOP')

    def _serve(self):
        try:
            with self.listener:
                conn, peer = self.listener.accept()
                with conn:
                    if peer[0] != HOST:
                        raise ProtocolError('NON_LOOPBACK_PEER')
                    conn.settimeout(2.0)
                    conn.sendall(json_line(self.version))
                    command = read_command(conn)
                    if command == b'?VERSION;':
                        conn.sendall(json_line(self.version))
                        command = read_command(conn)
                    if not command.startswith(b'?WATCH='):
                        raise ProtocolError('UNSUPPORTED_COMMAND')
                    watch = load_json(command[7:-1])
                    if watch != {'enable': True, 'json': True} or watch.get('enable') is not True or watch.get('json') is not True:
                        raise ProtocolError('UNSUPPORTED_WATCH_POLICY')
                    conn.sendall(json_line(DEVICES) + json_line(self.watch))
                    for record in self.records:
                        # Byte records exist only for malformed synthetic tests.
                        frame = record if isinstance(record, bytes) else json_line(record)
                        if self.fragment:
                            mid = len(frame) // 2
                            conn.sendall(frame[:mid]); conn.sendall(frame[mid:])
                        else:
                            conn.sendall(frame)
                    # Graceful EOF; gpsd commands permit a trailing CR/LF.
                    # Do not let an unread delimiter force TCP RST after TPV.
                    conn.shutdown(socket.SHUT_WR)
                    conn.settimeout(0.5)
                    try:
                        trailing = conn.recv(MAX_COMMAND + 1)
                        if trailing.strip(b'\r\n'):
                            raise ProtocolError('UNSUPPORTED_TRAILING_COMMAND')
                    except socket.timeout:
                        pass
                    self.result = 'SYNTHETIC_STREAM_SENT'
        except (OSError, ProtocolError, ValueError):
            # Never log exception contents, peer values, request or raw TPV.
            self.result = 'FIXTURE_CLOSED_OR_REJECTED'
