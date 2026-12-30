"""Off-target gpsfake(1) smoke test. No provider, receiver, or real-time clock."""
import io
import operator
import socket
import subprocess
import tempfile
from functools import reduce
from pathlib import Path

import gpsd_observer as gps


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
            stable |= item.observed is not None
    obs.end("replay-ended")
    assert stable and obs.latest is None
    print("gpsfake PTY / gpsd JSON 3.15 / stable unattested 3D / disconnected / no TX")


if __name__ == "__main__":
    replay()
