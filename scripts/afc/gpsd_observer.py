"""GPSD input for offline AFC location readiness; never a grant or RF control.

The only real connector is the local standard gpsd socket.  The observer
records complete individual reports, but cannot attest the physical source,
position confidence, device/provider authorisation or hardware enforcement.
"""
from __future__ import annotations

import datetime as dt
import json
import math
import re
import socket
from dataclasses import dataclass, field
from typing import Callable

from readiness import FixMetadata, LocationState, Readiness, assess

HOST, PORT = "127.0.0.1", 2947
MAX_FRAME = 10240
WATCH = b'?WATCH={"enable":true,"json":true};\n'
TPV_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$")
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


class InputError(ValueError):
    """Fixed diagnostic reason only, never raw report contents."""


def number(x):
    try:
        return type(x) in (float, int) and math.isfinite(x)
    except OverflowError:
        return False


def positive(x):
    return number(x) and x > 0


def unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise InputError("duplicate-member")
        out[k] = v
    return out


def reject_constant(_):
    raise InputError("invalid-number")


def frame(wire):
    raw = wire.readline(MAX_FRAME + 1)
    if not raw:
        raise InputError("source-disconnected")
    if len(raw) > MAX_FRAME or not raw.endswith(b"\r\n"):
        raise InputError("invalid-framing")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                         parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError, TypeError):
        raise InputError("invalid-json") from None
    if not isinstance(obj, dict) or type(obj.get("class")) is not str:
        raise InputError("invalid-report")
    return obj


def epoch_ns(s):
    if type(s) is not str or not TPV_TIME.fullmatch(s):
        raise InputError("invalid-epoch")
    try:
        d = dt.datetime.fromisoformat(s[:-1] + "+00:00") - EPOCH
    except (ValueError, OverflowError):
        raise InputError("invalid-epoch") from None
    return (d.days * 86400 + d.seconds) * 10**9 + d.microseconds * 1000


@dataclass(frozen=True)
class ClockSample:
    # Bound must be supplied by an independently qualified clock observer.
    # None is not a trusted UTC bound.  Never derive it from a TPV or fixture.
    utc_ns: int
    mono_ns: int
    bound_ns: int | None


@dataclass(frozen=True)
class Policy:
    device: str
    max_age_ns: int
    max_clock_bound_ns: int
    stable_horizontal_m: float
    stable_vertical_m: float
    max_horizontal_hint_m: float
    max_vertical_hint_m: float

    def __post_init__(self):
        if (type(self.device) is not str or not self.device or
                type(self.max_age_ns) is not int or self.max_age_ns <= 0 or
                type(self.max_clock_bound_ns) is not int or
                not 0 <= self.max_clock_bound_ns < self.max_age_ns or
                not all(positive(x) for x in
                        (self.stable_horizontal_m, self.stable_vertical_m,
                         self.max_horizontal_hint_m, self.max_vertical_hint_m))):
            raise InputError("invalid-observation-policy")


@dataclass(frozen=True)
class Observation:
    generation: int
    epoch_ns: int
    received_ns: int
    latitude: float = field(repr=False)
    longitude: float = field(repr=False)
    # GPSD height references are deliberately distinct; neither is AGL.
    alt_hae: float | None = field(repr=False)
    alt_msl: float | None = field(repr=False)
    horizontal_hint_m: float = field(repr=False)
    vertical_hint_m: float = field(repr=False)


@dataclass(frozen=True)
class Result:
    reason: str
    generation: int
    observed: Observation | None = field(repr=False)
    readiness: Readiness
    may_transmit: bool = field(default=False, init=False)


def distance_m(a, b):
    p, q = math.radians(a.latitude), math.radians(b.latitude)
    h = (math.sin((q-p)/2)**2 + math.cos(p)*math.cos(q) *
         math.sin(math.radians(b.longitude-a.longitude)/2)**2)
    return 6371000 * 2 * math.asin(math.sqrt(min(1., max(0., h))))


def point_tuple(o):
    return (o.latitude, o.longitude, o.alt_hae, o.alt_msl,
            o.horizontal_hint_m, o.vertical_hint_m)


class Observer:
    """One selected device; never merges TPVs or exports authority.

    Source naming and bounded UTC are necessary observation checks, NOT
    attestation.  Only independently qualified future code may establish
    source/confidence and lawful authority; this module has no such path.
    """
    def __init__(self, policy: Policy):
        self.policy = policy
        self.generation = 0
        self.active = False
        self.last_epoch = None       # retain across reconnect for this observer
        self.last_report = None
        self.last_clock = None
        self.anchor = None
        self.count = 0
        self.latest = None
        self.reason = "not-connected"

    def invalidate(self, reason):
        self.generation += 1
        self.anchor = self.latest = None
        self.count = 0
        self.reason = reason

    def start(self):
        self.active = True
        self.last_clock = None
        self.invalidate("waiting-for-source")

    def end(self, reason):
        self.active = False
        self.invalidate(reason)

    def check_clock(self, now):
        p = self.policy
        if not isinstance(now, ClockSample) or any(
                type(x) is not int or x < 0
                for x in (now.utc_ns, now.mono_ns, now.bound_ns)):
            raise InputError("clock-unverified")
        if now.bound_ns > p.max_clock_bound_ns:
            raise InputError("clock-uncertain")
        old = self.last_clock
        self.last_clock = now
        if old is not None and (now.mono_ns < old.mono_ns or
                abs((now.utc_ns-old.utc_ns)-(now.mono_ns-old.mono_ns)) >
                now.bound_ns+old.bound_ns):
            raise InputError("clock-discontinuity")

    def check_age(self, epoch, now):
        age = now.utc_ns - epoch
        if age < now.bound_ns or age + now.bound_ns >= self.policy.max_age_ns:
            raise InputError("stale-or-future-epoch")

    def parse(self, obj, now):
        p = self.policy
        if obj.get("device") != p.device:
            raise InputError("source-mismatch")
        if type(obj.get("mode")) is not int or obj["mode"] != 3:
            raise InputError("no-3d-fix")
        if "status" in obj and (type(obj["status"]) is not int or
                               obj["status"] not in (1, 2, 3, 4)):
            raise InputError("unsupported-fix-status")
        if obj.get("datum") != "WGS84":
            raise InputError("datum-unverified")
        epoch = epoch_ns(obj.get("time"))
        self.check_age(epoch, now)
        lat, lon = obj.get("lat"), obj.get("lon")
        if not (number(lat) and number(lon) and -90 <= lat <= 90 and
                -180 <= lon <= 180):
            raise InputError("incomplete-position")
        heights = []
        for field_name in ("altHAE", "altMSL"):
            val = obj.get(field_name)
            if field_name in obj and not number(val):
                raise InputError("invalid-height")
            heights.append(val)
        if all(x is None for x in heights):
            raise InputError("missing-height-reference")
        estimates = []
        if "eph" in obj:
            if not positive(obj["eph"]):
                raise InputError("invalid-error-hint")
            estimates.append(obj["eph"])
        if "epx" in obj or "epy" in obj:
            if not positive(obj.get("epx")) or not positive(obj.get("epy")):
                raise InputError("incomplete-error-hint")
            estimates.append(math.hypot(obj["epx"], obj["epy"]))
        vertical = obj.get("epv")
        if not estimates or not positive(vertical):
            raise InputError("missing-error-hint")
        horizontal = max(estimates)
        if (not positive(horizontal) or horizontal > p.max_horizontal_hint_m
                or vertical > p.max_vertical_hint_m):
            raise InputError("poor-error-hint")
        return Observation(self.generation, epoch, now.mono_ns, float(lat),
                           float(lon), *(None if x is None else float(x)
                                        for x in heights),
                           float(horizontal), float(vertical))

    def ingest(self, obj, now):
        if not self.active:
            return
        try:
            self.check_clock(now)
            # A fresh TPV cannot complete a stability run whose last TPV expired.
            if (self.anchor is not None and
                    now.utc_ns - self.last_epoch + now.bound_ns >= self.policy.max_age_ns):
                self.invalidate("observation-expired")
            report = self.parse(obj, now)
            if self.last_epoch is not None and report.epoch_ns < self.last_epoch:
                raise InputError("out-of-order-epoch")
            if report.epoch_ns == self.last_epoch:
                if point_tuple(report) != self.last_report:
                    raise InputError("conflicting-epoch")
                return  # identical duplicate cannot extend freshness/stability
            self.last_epoch, self.last_report = report.epoch_ns, point_tuple(report)
            moving = False
            if self.anchor is not None:
                moving = distance_m(self.anchor, report) > self.policy.stable_horizontal_m
                for key in ("alt_hae", "alt_msl"):
                    old, new = getattr(self.anchor, key), getattr(report, key)
                    if ((old is None) != (new is None) or
                        (old is not None and abs(new-old) > self.policy.stable_vertical_m)):
                        moving = True
            if moving:
                self.invalidate("location-changed")
                report = Observation(self.generation, report.epoch_ns, report.received_ns,
                                     *point_tuple(report))
            if self.anchor is None:
                self.anchor = report
            self.count += 1
            if self.count >= 3:
                self.latest, self.reason = report, "stable-observation-unattested"
            else:
                self.latest, self.reason = None, "need-three-distinct-3d-epochs"
        except InputError as e:
            self.invalidate(str(e))

    def result(self, now):
        # A caller must ask for current state, not reuse an old saved result.
        if self.latest is not None:
            try:
                self.check_clock(now)
                self.check_age(self.latest.epoch_ns, now)
                age = now.mono_ns - self.latest.received_ns
                if not 0 <= age < self.policy.max_age_ns:
                    raise InputError("stale-or-future-observation")
            except InputError as e:
                self.invalidate(str(e))
        latest = self.latest if self.active else None
        # Protocol/readiness shape alone is never source/confidence verification.
        fix = None if latest is None else FixMetadata(
            latest.generation, latest.received_ns, LocationState.STABLE_3D,
            source_verified=False, confidence_verified=False)
        ready = assess(fix, generation=self.generation,
                       now_ns=now.mono_ns if isinstance(now, ClockSample) else 0,
                       max_age_ns=self.policy.max_age_ns)
        return Result(self.reason, self.generation, latest, ready)


def version(obj):
    if (obj.get("class") != "VERSION" or type(obj.get("proto_major")) is not int
            or obj["proto_major"] != 14 or type(obj.get("proto_minor")) is not int
            or obj["proto_minor"] != 0):
        raise InputError("unsupported-gpsd-version")


def devices(obj, expected):
    listing = obj.get("devices")
    if (not isinstance(listing, list) or len(listing) != 1
            or not isinstance(listing[0], dict) or
            listing[0].get("class") != "DEVICE" or listing[0].get("path") != expected):
        raise InputError("ambiguous-device-set")


def watch(obj):
    if (obj.get("enable") is not True or obj.get("json") is not True
            or obj.get("nmea", False) is not False
            or type(obj.get("raw", 0)) is not int or obj.get("raw", 0) != 0):
        raise InputError("watch-mismatch")


def observe_connected(conn, observer: Observer, clock: Callable[[], ClockSample],
                      publish: Callable[[Result], None]):
    """Natural blocking poller, called outside hostapd's event loop.
    Connected-socket boundary permits isolated protocol fixtures, not a
    fixture mode or proof of a real receiver.  EOF/timeout always revokes.
    """
    observer.start()
    reason = "source-disconnected"
    try:
        with conn.makefile("rb") as wire:
            version(frame(wire))
            conn.sendall(WATCH)
            seen = set()
            while seen != {"DEVICES", "WATCH"}:
                obj = frame(wire)
                kind = obj["class"]
                if kind in seen:
                    raise InputError("ambiguous-handshake")
                if kind == "DEVICES":
                    devices(obj, observer.policy.device)
                elif kind == "WATCH":
                    watch(obj)
                else:
                    raise InputError("incomplete-handshake")
                seen.add(kind)
            while True:
                obj = frame(wire)
                kind = obj["class"]
                if kind == "TPV":
                    now = clock()
                    observer.ingest(obj, now)
                    publish(observer.result(now))
                elif kind == "DEVICES":
                    devices(obj, observer.policy.device)
                    observer.invalidate("device-set-reported")
                    publish(observer.result(clock()))
                elif kind == "DEVICE":
                    if obj.get("path") != observer.policy.device:
                        raise InputError("source-mismatch")
                    observer.invalidate("device-event")
                    publish(observer.result(clock()))
                elif kind in ("ERROR", "VERSION", "WATCH"):
                    raise InputError("stream-changed")
                elif "device" in obj and obj["device"] != observer.policy.device:
                    raise InputError("source-mismatch")
                else:
                    # Non-location traffic cannot conceal an expired fix.
                    had_fix = observer.latest is not None
                    status = observer.result(clock())
                    if had_fix and status.observed is None:
                        publish(status)
    except InputError as e:
        reason = str(e)
    except OSError:
        reason = "source-disconnected-or-timeout"
    finally:
        observer.end(reason)
        publish(observer.result(clock()))


def poll_local(observer: Observer, clock: Callable[[], ClockSample],
               publish: Callable[[Result], None], *, timeout_s: float):
    """Explicit opt-in local gpsd read; no service, provider or config writer."""
    if not positive(timeout_s):
        raise InputError("invalid-timeout")
    timeout_s = min(timeout_s, observer.policy.max_age_ns / 10**9)
    try:
        with socket.create_connection((HOST, PORT), timeout=timeout_s) as conn:
            conn.settimeout(timeout_s)
            observe_connected(conn, observer, clock, publish)
    except OSError:
        observer.end("gpsd-unavailable")
        publish(observer.result(clock()))
