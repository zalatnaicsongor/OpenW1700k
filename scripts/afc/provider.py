"""Read-only, single-channel SDI inquiry. No default provider or radio transport."""
import http.client
import json
import re
import secrets
import ssl
import time
from dataclasses import dataclass, field, replace
from decimal import Decimal, ROUND_FLOOR, InvalidOperation
from urllib.parse import urlsplit

import gpsd_observer as gps

NS = 10**9
MAX_REPLY = 65536


def require(condition):
    if not condition:
        raise ValueError("unavailable")


def clock(bound_ns):
    # Include the sampling interval in the independently measured UTC bound.
    require(hasattr(time, "CLOCK_BOOTTIME") and type(bound_ns) is int and bound_ns >= 0)
    before = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    utc = time.time_ns()
    boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    return gps.ClockSample(utc, boot, bound_ns + boot - before)


@dataclass(frozen=True, repr=False)
class Provider:
    endpoint: str
    version: str
    ruleset: str
    certification_id: str
    serial: str
    ca: str
    certificate: str
    key: str

    def post(self, payload, device):
        url = urlsplit(self.endpoint)
        require(url.scheme == "https" and url.hostname and url.username is None
                and not url.fragment and url.path.startswith("/") and not url.query)
        require(not device.startswith("synthetic:") or url.hostname == "127.0.0.1")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(self.ca)
        ctx.load_cert_chain(self.certificate, self.key)
        conn = http.client.HTTPSConnection(url.hostname, url.port, context=ctx, timeout=5)
        try:
            conn.request("POST", url.path, payload, {"Content-Type": "application/json",
                                                    "Accept": "application/json"})
            with conn.getresponse() as reply:
                require(reply.status == 200 and reply.headers.get_content_type() == "application/json")
                body = reply.read(MAX_REPLY + 1)
                require(len(body) <= MAX_REPLY and
                        (reply.length is None or reply.length == 0))
                return body
        finally:
            conn.close()


@dataclass(frozen=True)
class Radio:
    wiphy: int
    radio: int
    control_mhz: int
    center_mhz: int
    width_mhz: int
    max_eirp: int  # independently qualified ceilings, hundredths of dBm
    max_psd: int   # hundredths of dBm/MHz
    center2_mhz: int = 0
    puncturing: int = 0

    def channel(self):
        require(all(type(x) is int for x in vars(self).values()))
        require(min(self.wiphy, self.radio) >= 0 and not self.center2_mhz and not self.puncturing)
        width = self.width_mhz
        op = {20: 131, 40: 132, 80: 133, 160: 134, 320: 137}[width]
        low = self.center_mhz - width // 2
        high = low + width
        require(5945 <= low < high <= 7125 and (low - 5945) % min(160, width) == 0
                and self.control_mhz in range(low + 10, high, 20))
        return op, (self.center_mhz - 5950) // 5, low, high


@dataclass(frozen=True, repr=False)
class Installation:
    """Externally verified for this provider, receiver, device, radio and fix."""
    provider: Provider
    radio: Radio
    device: str
    fix: gps.Observation
    radius95_m: int
    agl_m: float
    vertical95_m: int
    indoor: int
    band_low_mhz: int
    band_high_mhz: int

    def request(self, nonce):
        p, f = self.provider, self.fix
        require(all(isinstance(x, str) and x.strip() for x in vars(p).values()))
        require(all(type(x) is int for x in (self.radius95_m, self.vertical95_m,
                                             self.indoor, self.band_low_mhz, self.band_high_mhz)))
        require(self.indoor in (1, 2) and gps.positive(self.agl_m)
                and self.radius95_m >= f.horizontal_hint_m
                and self.vertical95_m >= f.vertical_hint_m)
        op, cfi, low, high = self.radio.channel()
        require(5925 <= self.band_low_mhz <= low < high <= self.band_high_mhz <= 7125)
        center = dict(latitude=f.latitude, longitude=f.longitude)
        ellipse = dict(center=center, majorAxis=self.radius95_m, minorAxis=self.radius95_m,
                       orientation=0)
        elevation = dict(height=self.agl_m, heightType="AGL", verticalUncertainty=self.vertical95_m)
        cert = dict(rulesetId=p.ruleset, id=p.certification_id)
        width = high - low
        inquiry = dict(requestId=nonce,
                       deviceDescriptor=dict(serialNumber=p.serial, certificationId=[cert]),
                       location=dict(ellipse=ellipse, elevation=elevation, indoorDeployment=self.indoor),
                       inquiredChannels=[dict(globalOperatingClass=op, channelCfi=[cfi])],
                       inquiredFrequencyRange=[dict(lowFrequency=max(low-width, self.band_low_mhz),
                                                    highFrequency=min(high+width, self.band_high_mhz))])
        return json.dumps(dict(version=p.version, availableSpectrumInquiryRequests=[inquiry]),
                          allow_nan=False).encode()


def hundredths(x):
    require(type(x) in (int, Decimal) and -200 <= x <= 100)
    # Avoid rounding negative fractions towards zero.
    d = Decimal(x)
    require(len(d.as_tuple().digits) <= 24 and d.as_tuple().exponent >= -24)
    return int((d * 100).to_integral_value(rounding=ROUND_FLOOR))


def response(body, site, nonce):
    doc = json.loads(body.decode("utf-8"), object_pairs_hook=gps.unique,
                     parse_float=Decimal, parse_constant=gps.reject_constant)
    require(doc["version"] == site.provider.version and type(doc["availableSpectrumInquiryResponses"]) is list)
    row, = doc["availableSpectrumInquiryResponses"]
    require(row["rulesetId"] == site.provider.ruleset and row["requestId"] == nonce)
    code = row["response"]["responseCode"]
    require(type(code) is int and code == 0)
    expiry = row["availabilityExpireTime"]
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", expiry))
    r = site.radio
    op, cfi, low, high = r.channel()
    require(type(row["availableChannelInfo"]) is list)
    chan, = row["availableChannelInfo"]
    require(set(chan) == {"globalOperatingClass", "channelCfi", "maxEirp"}
            and type(chan["globalOperatingClass"]) is int and chan["globalOperatingClass"] == op
            and chan["channelCfi"] == [cfi] and type(chan["channelCfi"][0]) is int
            and type(chan["maxEirp"]) is list)
    power, = chan["maxEirp"]
    eirp = min(r.max_eirp, hundredths(power))
    require(type(row["availableFrequencyInfo"]) is list)
    spans = []
    for item in row["availableFrequencyInfo"]:
        band = item["frequencyRange"]
        a, b = band["lowFrequency"], band["highFrequency"]
        require(type(a) is int and type(b) is int and site.band_low_mhz <= a < b <= site.band_high_mhz
                and set(item) == {"frequencyRange", "maxPsd"}
                and set(band) == {"lowFrequency", "highFrequency"})
        spans.append((a, b, hundredths(item["maxPsd"])))
    # Bound PSD by the channel EIRP density too. Round the bandwidth term up.
    density = eirp - {20: 1302, 40: 1603, 80: 1904, 160: 2205, 320: 2506}[high-low]
    psd = min(r.max_psd, density)
    cursor = low
    for a, b, limit in sorted(spans):
        if a < high and b > low:
            require(a <= cursor)
            cursor = max(cursor, b)
            psd = min(psd, limit)
    require(cursor >= high)
    return gps.epoch_ns(expiry), (low * 1000, high * 1000, psd), eirp


@dataclass(frozen=True)
class Advisory:
    radio: Radio
    session: str
    generation: int
    occupied: tuple
    eirp: int
    expires_boottime_ns: int
    role: str = field(default="SP-AP", init=False)
    may_transmit: bool = field(default=False, init=False)


def same_installation(a, b):
    # GPSD reports consecutive timestamps even for a fixed antenna. Reuse an
    # inquiry only while the independently qualified location and all other
    # installation inputs are unchanged. Never reuse across a receiver epoch.
    return (a is not None and b is not None
            and a.fix.generation == b.fix.generation
            and gps.point_tuple(a.fix) == gps.point_tuple(b.fix)
            and replace(a, fix=b.fix) == b)


class Controller:
    """Call on observer events and at next_wake_ns. Only update() returns current data."""
    driver_status = "unsupported"

    def __init__(self, observer, qualify=None, utc_bound=None):
        self.observer, self.qualify = observer, qualify
        self.utc_bound = utc_bound
        self.session = secrets.token_hex(16)
        self.generation = 0
        self.revoke()

    def revoke(self):
        self._site = self._reply = self.next_wake_ns = self._expiry_utc = None
        self.generation += 1

    def _current(self):
        require(callable(self.qualify) and callable(self.utc_bound))
        now = clock(self.utc_bound())
        fix = self.observer.result(now).observed
        require(fix is not None)
        site = self.qualify(self.observer.policy.device, fix)
        require(isinstance(site, Installation) and site.fix is fix
                and site.device == self.observer.policy.device)
        return now, site

    def update(self):
        try:
            start, site = self._current()
            if (self._reply and same_installation(self._site, site)
                    and start.mono_ns < self.next_wake_ns):
                # A fresh clock bound can move the conservative UTC cutoff
                # earlier even when the location and grant are unchanged.
                remaining = self._expiry_utc - start.utc_ns - start.bound_ns
                if remaining > 0:
                    deadline = min(self._reply.expires_boottime_ns, start.mono_ns + remaining)
                    if deadline < self._reply.expires_boottime_ns:
                        self._reply = replace(self._reply, expires_boottime_ns=deadline)
                        self.next_wake_ns = min(self.next_wake_ns,
                                                start.mono_ns + (deadline - start.mono_ns) * 4 // 5)
                    return self._reply
            self.revoke()
            generation = self.generation
            nonce = secrets.token_hex(16)
            raw = site.provider.post(site.request(nonce), site.device)
            expiry, segment, eirp = response(raw, site, nonce)
            end, current = self._current()
            require(same_installation(site, current) and generation == self.generation)
            rtt = end.mono_ns - start.mono_ns
            require(0 <= rtt <= 5 * NS)
            remaining = expiry - end.utc_ns - end.bound_ns - rtt
            require(0 < remaining <= 86400 * NS)
            deadline = end.mono_ns + remaining
            self._site = current
            self._expiry_utc = expiry - rtt
            self._reply = Advisory(site.radio, self.session, generation, (segment,), eirp, deadline)
            age_limit = self.observer.policy.max_age_ns
            self.next_wake_ns = min(end.mono_ns + remaining * 4 // 5,
                                    current.fix.received_ns + age_limit,
                                    end.mono_ns + current.fix.epoch_ns + age_limit - end.utc_ns - end.bound_ns)
            return self._reply
        except (ValueError, KeyError, TypeError, IndexError, OverflowError, InvalidOperation,
                RecursionError, OSError, http.client.HTTPException):
            self.revoke()
            return None
        except Exception:
            self.revoke()
            raise
