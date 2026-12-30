"""Isolated GPSD → inquiry metadata → mock response → channel calculation."""
import datetime as dt
import itertools
import json
import math
import socket
from dataclasses import dataclass, field

import gpsd_observer as g
import gpsd_fixture as f
import example_response as oracle

Ns = 10**9
NOW = g.epoch_ns("2000-01-01T12:00:00Z")
CLOCK = g.ClockSample(NOW, 20 * Ns, 0)
POLICY = g.Policy(f.DEVICE, 5*Ns, 1000000, 5., 5., 50., 100.)
# Invented arithmetic limits for this fixture only, NOT physical/legal limits.
ORDINARY_PSD_FIXTURE = 0.0
DEVICE_TOTAL_FIXTURE = 9.0
REQUEST_NUMBERS = itertools.count(1)  # process-local: this fixture has no external transport


@dataclass(frozen=True)
class FixtureRequest:
    observation: g.Observation = field(repr=False)
    metadata: dict = field(repr=False)


@dataclass(frozen=True)
class FixtureCalculation:
    reason: str
    synthetic_metadata_valid: bool = False
    example_psd_dbm_mhz: float | None = None
    example_total_dbm: float | None = None
    may_transmit: bool = field(default=False, init=False)


def fixture_request(observer, now):
    # This function is test-only and cannot accept a real selected GPSD device.
    if observer.policy.device != f.DEVICE:
        return None
    result = observer.result(now)
    o = result.observed
    if o is None or result.readiness.metadata_ready or result.may_transmit:
        return None
    # Deliberately non-wire-compatible. Map actual observed center and
    # uncertainty/height *hints* as input preview, not certified AFC geometry.
    meta = {"fixture": oracle.FIXTURE_MARK, "version": oracle.FIXTURE_VERSION,
            "requestId": oracle.FIXTURE_ID, "rulesetId": oracle.FIXTURE_RULESET,
            "fixtureRequestNumber": next(REQUEST_NUMBERS),
            "locationInput": {"center": {"latitude": o.latitude, "longitude": o.longitude},
                              "altHAE": o.alt_hae, "altMSL": o.alt_msl,
                              "horizontalHintM": o.horizontal_hint_m,
                              "verticalHintM": o.vertical_hint_m},
            "occupied": [5965, 5985]}
    return FixtureRequest(o, meta)


def fixture_reply(request):
    reply = oracle.base_reply()
    reply["fixtureRequestNumber"] = request.metadata["fixtureRequestNumber"]
    return reply


def fixture_calculate(observer, now, request, reply, *, region="US-test"):
    result = observer.result(now)
    o = result.observed
    if (observer.policy.device != f.DEVICE or request is None or o is None or
            request.observation is not o or
            request.metadata.get("fixture") != oracle.FIXTURE_MARK):
        return FixtureCalculation("OBSERVATION_REVOKED")
    if (not isinstance(reply, dict) or type(reply.get("fixtureRequestNumber")) is not int
            or reply["fixtureRequestNumber"] != request.metadata["fixtureRequestNumber"]):
        return FixtureCalculation("REQUEST_MISMATCH")
    # The fixture uses a non-standard ruleset, never a provider credential.
    # This mapping never supplies hostapd.
    ctx = oracle.base_context()
    ctx["region"] = region
    ctx["location"] = {"id": ctx["request_location_id"], "region": "US-test",
                       "valid": True, "fresh": True,
                       "uncertainty_m": request.metadata["locationInput"]["horizontalHintM"]}
    # Evaluate the example response at the observation time.
    when = f.NOW + dt.timedelta(microseconds=(now.utc_ns - NOW)//1000)
    verdict = oracle.evaluate_fixture(ctx, json.dumps(reply), when)
    if not verdict.synthetic_metadata_valid:
        return FixtureCalculation(verdict.reason)
    low, high = request.metadata["occupied"]
    if [low, high] != [ctx["occupied_low_mhz"], ctx["occupied_high_mhz"]]:
        return FixtureCalculation("REQUEST_RANGE_MISMATCH")
    ranges = oracle.item(reply)["availableFrequencyInfo"]
    # The response parser has already required full occupied interval coverage and
    # validated all PSDs. Take the restrictive minimum over every overlapping
    # interval, including multi-range overlaps. No active channel or driver API.
    limits = [x["maxPsd"] for x in ranges
              if x["frequencyRange"]["lowFrequency"] < high and
              x["frequencyRange"]["highFrequency"] > low]
    psd = min(ORDINARY_PSD_FIXTURE, *limits)
    power = min(DEVICE_TOTAL_FIXTURE, psd + 10*math.log10(high-low))
    return FixtureCalculation("SYNTHETIC_CALCULATION_ONLY", True, psd, power)


def records(**kw):
    return [f.fixture_tpv(f.NOW-dt.timedelta(seconds=i), **kw) for i in (3, 2, 1)]


def run_socket(items, *, fragment=False, version=None, watch=None, clock=CLOCK,
               during=None, observer=None):
    observer = observer or g.Observer(POLICY)
    history = []
    def publish(r):
        history.append(r)
        if during is not None:
            during(observer, r)
    with f.MockGpsd(items, version=version, watch=watch, fragment=fragment) as mock:
        assert mock.port != g.PORT
        with socket.create_connection((f.HOST, mock.port), timeout=2) as conn:
            conn.settimeout(2)
            g.observe_connected(conn, observer, lambda: clock, publish)
    if mock.result != "SYNTHETIC_STREAM_SENT" and not history:
        raise RuntimeError("gpsd fixture did not run")
    return observer, history
