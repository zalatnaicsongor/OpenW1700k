"""Off-target gpsfake(1) to a loopback AFC test server. No real grant or radio."""
import datetime as dt
import io
import json
import math
import operator
import socket
import subprocess
import tempfile
from dataclasses import replace
from functools import reduce
from pathlib import Path
from unittest.mock import patch

import gpsd_observer as gps


def inquiry(obs, now):
    # The PTY replay's clock and identity belong only to this fixture.
    # Reuse the same local mutual-TLS test endpoint as the unit suite.
    from provider import Controller, Installation, NS, Radio
    from test_provider import answer, loopback_server

    received = []
    initial = obs.latest
    expire = dt.datetime.fromtimestamp((now.utc_ns + 4*NS)//NS, dt.timezone.utc)
    expiry = expire.strftime("%Y-%m-%dT%H:%M:%SZ")
    with loopback_server() as (server, provider):
        def qualify(device, fix):
            assert device == obs.policy.device and fix is obs.latest
            return Installation(provider, Radio(0, 1, 5975, 5975, 20, 1600, 500),
                                device, fix, math.ceil(fix.horizontal_hint_m), 4,
                                math.ceil(fix.vertical_hint_m), 2, 5925, 6425)

        def reply(request):
            row = request["availableSpectrumInquiryRequests"][0]
            center = row["location"]["ellipse"]["center"]
            assert center == {"latitude": initial.latitude, "longitude": initial.longitude}
            assert row["location"]["ellipse"]["majorAxis"] >= initial.horizontal_hint_m
            assert row["deviceDescriptor"]["certificationId"][0]["id"] == "non-operational-test"
            received.append(row["requestId"])
            result = answer(request)
            result["availableSpectrumInquiryResponses"][0]["availabilityExpireTime"] = expiry
            if len(received) > 1:
                result["availableSpectrumInquiryResponses"][0]["availableChannelInfo"][0]["maxEirp"] = [7]
            return json.dumps(result).encode()

        server.reply = reply
        controller = Controller(obs, qualify, lambda: now.bound_ns)
        with patch("provider.clock", side_effect=lambda bound: now):
            assert Controller(obs).update() is None and not received
            a = controller.update()
            assert a is not None and not a.may_transmit and a.eirp == 1600
            assert a.occupied == ((5965000, 5985000, -201),)
            assert controller.driver_status == "unsupported"
            delta = controller.next_wake_ns - now.mono_ns
            now = replace(now, utc_ns=now.utc_ns+delta, mono_ns=now.mono_ns+delta)
            b = controller.update()
            assert b is not None and not b.may_transmit and b.eirp == 700
            assert b.occupied == ((5965000, 5985000, -602),)
            assert b.generation > a.generation and b.expires_boottime_ns == a.expires_boottime_ns
            assert len(received) == 2 and received[0] != received[1]
            delta = b.expires_boottime_ns - now.mono_ns
            now = replace(now, utc_ns=now.utc_ns+delta, mono_ns=now.mono_ns+delta)
            assert controller.update() is None and controller.next_wake_ns is None
            assert len(received) == 3
            return {"source": "gpsfake-pty-gpsd-json-3.15", "provider": "loopback-mtls-fixture",
                    "channel": 5, "initial_eirp_centidbm": a.eirp,
                    "lower_eirp_centidbm": b.eirp, "expired": True,
                    "driver_status": controller.driver_status, "may_transmit": False}


def replay():
    with tempfile.TemporaryDirectory() as work:
        log = Path(work) / "static.nmea"
        with log.open("w") as out:
            for i in range(8):
                t = f"1200{i:02}.00"
                for sentence in (
                    f"GPRMC,{t},A,0000.0000,N,00000.0000,E,0.0,0.0,010124,,,A",
                    "GPDTM,W84,,,,,,,W84",
                    "GPGSA,A,3,01,02,03,04,05,06,07,08,,,,,1.5,0.9,1.2",
                    f"GPGGA,{t},0000.0000,N,00000.0000,E,1,08,0.9,10.0,M,0.0,M,,",
                ):
                    print(f"${sentence}*{reduce(operator.xor, sentence.encode()):02X}", file=out)
        with socket.socket() as sock:
            sock.bind((gps.HOST, 0))
            port = sock.getsockname()[1]
        assert port != gps.PORT
        result = subprocess.run(["gpsfake", "-1", "-p", "-q", "-c", "0.02", "-W", "10",
                                 "-P", str(port), "-r", gps.WATCH.decode().strip(), str(log)],
                                stdout=subprocess.PIPE, check=True, timeout=20)
    # gpsfake -p is the TCP watcher. Consume its original JSON frames.
    wire = io.BytesIO(result.stdout)
    gps.version(gps.frame(wire))
    listing = gps.frame(wire)
    device = listing["devices"][0]["path"]
    assert listing["class"] == "DEVICES" and device.startswith("/dev/")
    gps.devices(listing, device)
    watched = gps.frame(wire)
    assert watched["class"] == "WATCH"
    gps.watch(watched)
    obs = gps.Observer(gps.Policy(device, 5*10**9, 0, 5, 5, 50, 100))
    obs.start()
    stable = False
    while wire.tell() < len(result.stdout):
        row = gps.frame(wire)
        if row["class"] == "DEVICE":
            obs.invalidate("device-event")
        if row["class"] == "TPV":
            # Historical test epoch only. Never infer real UTC trust from TPV.
            epoch = gps.epoch_ns(row["time"])
            now = gps.ClockSample(epoch, epoch, 0)
            obs.ingest(row, now)
            item = obs.result(now)
            assert not item.may_transmit and not item.readiness.metadata_ready
            if item.observed is not None and not stable:
                print(json.dumps(inquiry(obs, now), sort_keys=True))
                stable = True
                break
    obs.end("replay-ended")
    assert stable and obs.latest is None
    print("gpsfake PTY / gpsd JSON 3.15 / stable unattested 3D / disconnected / no TX")


if __name__ == "__main__":
    replay()
