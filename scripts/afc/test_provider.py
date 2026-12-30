"""SDI responses stay on the test host, including the mutual TLS exchange."""
import datetime as dt
import json
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import example
import gpsd_observer as gps
from provider import Controller, Installation, NS, Provider, Radio, clock


class ClockDomain(unittest.TestCase):
    def test_utc_sampling_margin(self):
        with patch("time.CLOCK_BOOTTIME", 7, create=True), \
                patch("time.clock_gettime_ns", side_effect=[100, 103]) as boot, \
                patch("time.time_ns", return_value=200):
            self.assertEqual(clock(2), gps.ClockSample(200, 103, 5))
            boot.assert_called_with(7)
        with self.assertRaises(ValueError):
            clock(None)


def answer(request):
    return {"version": "1.1", "availableSpectrumInquiryResponses": [{
        "response": {"responseCode": 0}, "rulesetId": "fixture",
        "requestId": request["availableSpectrumInquiryRequests"][0]["requestId"],
        "availabilityExpireTime": "2000-01-01T12:00:04Z",
        "availableChannelInfo": [{"globalOperatingClass": 131, "channelCfi": [5], "maxEirp": [18]}],
        "availableFrequencyInfo": [
            {"frequencyRange": {"lowFrequency": 5965, "highFrequency": 5978}, "maxPsd": 1},
            {"frequencyRange": {"lowFrequency": 5970, "highFrequency": 5985}, "maxPsd": -2.009}
        ]
    }]}


@contextmanager
def loopback_server():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            data = self.server.reply(req)
            self.send_response(self.server.code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with tempfile.TemporaryDirectory() as work, HTTPServer(("127.0.0.1", 0), Handler) as server:
        cert, key = [str(Path(work) / x) for x in ("cert.pem", "key.pem")]
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        tls.load_verify_locations(cert)
        tls.verify_mode = ssl.CERT_REQUIRED
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.code = 200
        server.reply = lambda req: json.dumps(answer(req)).encode()
        provider = Provider(f"https://127.0.0.1:{server.server_port}/inquiry", "1.1", "fixture",
                            "non-operational-test", "test", cert, cert, key)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server, provider
        finally:
            server.shutdown()
            thread.join()


class TestInquiry(unittest.TestCase):
    def setUp(self):
        self.obs = gps.Observer(example.POLICY)
        self.now = example.CLOCK
        self.obs.start()
        for row in example.records():
            self.obs.ingest(row, self.now)
        p = Provider("https://unused.invalid/fixture", "1.1", "fixture", "test", "test",
                     "unused", "unused", "unused")
        self.site = Installation(p, Radio(0, 1, 5975, 5975, 20, 1600, 500),
                                 example.f.DEVICE, self.obs.latest, 10, 4, 15, 2, 5925, 6425)
        self.controller = Controller(self.obs, lambda *_: self.site, lambda: self.now.bound_ns)
        self.requests = []
        sample = patch("provider.clock", side_effect=lambda bound: self.now)
        sample.start()
        self.addCleanup(sample.stop)

    def advance(self, ns):
        self.now = replace(self.now, utc_ns=self.now.utc_ns + ns, mono_ns=self.now.mono_ns + ns)

    def send(self, raw, device=None):
        request = json.loads(raw)
        self.requests.append(request)
        return json.dumps(answer(request)).encode()

    def test_exact_caps_renewal_and_rejection(self):
        c = self.controller
        with patch.object(Provider, "post", self.send):
            a = c.update()
            self.assertEqual(a.occupied, ((5965000, 5985000, -201),))
            self.assertEqual(a.eirp, 1600)
            self.assertFalse(a.may_transmit)
            self.assertEqual(c.driver_status, "unsupported")
            self.assertIs(c.update(), a)
            self.assertEqual(len(self.requests), 1)
            req = self.requests[0]["availableSpectrumInquiryRequests"][0]
            self.assertEqual(req["location"]["elevation"]["heightType"], "AGL")
            self.assertEqual(req["location"]["elevation"]["height"], 4)
            self.assertEqual(req["inquiredChannels"], [{"globalOperatingClass": 131, "channelCfi": [5]}])
            self.assertEqual(c.next_wake_ns, self.now.mono_ns + 3200000000)
            self.advance(3200000000)
            b = c.update()
            self.assertGreater(b.generation, a.generation)
            self.assertEqual(a.expires_boottime_ns, b.expires_boottime_ns)
            self.assertNotEqual(*self.requests)
        self.advance(650000000)
        with patch.object(Provider, "post", side_effect=TimeoutError):
            self.assertIsNone(c.update())
            self.assertIsNone(c.next_wake_ns)

    def test_stable_new_epoch_does_not_repeat_inquiry(self):
        def refresh():
            self.advance(NS)
            self.obs.ingest(example.f.fixture_tpv(example.f.NOW + dt.timedelta(seconds=1)), self.now)
            self.site = replace(self.site, fix=self.obs.latest)
        with patch.object(Provider, "post", self.send):
            a = self.controller.update()
            refresh()
            self.assertIsNotNone(self.obs.latest)
            self.assertIs(self.controller.update(), a)
            self.assertEqual(len(self.requests), 1)
            self.site = replace(self.site, radius95_m=20)
            b = self.controller.update()
            self.assertGreater(b.generation, a.generation)
            self.assertEqual(len(self.requests), 2)

    def test_wrong_or_incomplete_reply(self):
        def bad(raw, device):
            doc = answer(json.loads(raw))
            row = doc["availableSpectrumInquiryResponses"][0]
            change(doc, row, row["availableChannelInfo"][0], row["availableFrequencyInfo"])
            return json.dumps(doc).encode()
        with patch.object(Provider, "post", side_effect=bad):
            for change in (
                lambda d,r,c,f: d.update(version="1.4"),
                lambda d,r,c,f: d["availableSpectrumInquiryResponses"].append(r),
                lambda d,r,c,f: r.update(requestId="old"),
                lambda d,r,c,f: r.update(rulesetId="other"),
                lambda d,r,c,f: r.update(response={"responseCode": 101}),
                lambda d,r,c,f: r.update(response={"responseCode": False}),
                lambda d,r,c,f: r.pop("availabilityExpireTime"),
                lambda d,r,c,f: r.update(availabilityExpireTime="2000-01-01T12:00:00Z"),
                lambda d,r,c,f: r.update(availabilityExpireTime="2000-02-31T12:00:00Z"),
                lambda d,r,c,f: c.update(channelCfi=[9]),
                lambda d,r,c,f: c.update(globalOperatingClass=132),
                lambda d,r,c,f: c.update(maxEirp=[]),
                lambda d,r,c,f: c.update(maxEirp=[float("nan")]),
                lambda d,r,c,f: f.clear(),
                lambda d,r,c,f: f[0]["frequencyRange"].update(highFrequency=5969),
                lambda d,r,c,f: f[1].update(maxPsd=True),
            ):
                with self.subTest(line=change.__code__.co_firstlineno):
                    self.assertIsNone(self.controller.update())
        for data in (b'{"version":"1.1","version":"1.1"}', b'{}trailing', b'\xff'):
            with patch.object(Provider, "post", return_value=data):
                self.assertIsNone(self.controller.update())

    def test_fixture_cannot_reach_external_service(self):
        with self.assertRaises(ValueError):
            self.site.provider.post(b"{}", self.site.device)

    def test_default_and_clock_domain(self):
        with patch.object(Provider, "post") as post:
            self.assertIsNone(Controller(self.obs).update())
            with patch("provider.clock", side_effect=ValueError):
                self.assertIsNone(self.controller.update())
            post.assert_not_called()

    def test_changed_clock_confidence(self):
        with patch.object(Provider, "post", self.send):
            self.assertIsNotNone(self.controller.update())
            self.now = replace(self.now, bound_ns=None)
            self.assertIsNone(self.controller.update())
            self.assertIsNone(self.controller.next_wake_ns)

    def test_full_channel_and_lower_renewal(self):
        self.site = replace(self.site, radio=replace(self.site.radio, center_mhz=5985, width_mhz=80))
        def wide(raw, device):
            doc = answer(json.loads(raw))
            row = doc["availableSpectrumInquiryResponses"][0]
            row["availableChannelInfo"][0].update(globalOperatingClass=133, channelCfi=[7],
                                                   maxEirp=[power])
            row["availableFrequencyInfo"] = [
                dict(frequencyRange=dict(lowFrequency=5945, highFrequency=6025), maxPsd=1)]
            return json.dumps(doc).encode()
        with patch.object(Provider, "post", side_effect=wide):
            power = 12
            a = self.controller.update()
            self.assertEqual(a.occupied, ((5945000, 6025000, -704),))
            power = 7
            self.advance(3200000000)
            b = self.controller.update()
            self.assertEqual(b.eirp, 700)
            self.assertEqual(b.occupied, ((5945000, 6025000, -1204),))
            self.assertGreater(b.generation, a.generation)

    def test_loss_before_send(self):
        site = self.site
        with patch.object(Provider, "post") as post:
            for self.site in (None, replace(site, radius95_m=1), replace(site, vertical95_m=1),
                              replace(site, device="other"), replace(site, agl_m=None),
                              replace(site, radio=replace(site.radio, puncturing=1)),
                              replace(site, radio=replace(site.radio, control_mhz=5995)),
                              replace(site, radio=replace(site.radio, width_mhz=80))):
                self.assertIsNone(self.controller.update())
            post.assert_not_called()

    def test_clock_and_revoke(self):
        def delayed(raw, device):
            self.advance(100000000)
            return self.send(raw)
        self.now = replace(self.now, bound_ns=1000000)
        with patch.object(Provider, "post", side_effect=delayed):
            a = self.controller.update()
            self.assertEqual(a.expires_boottime_ns, example.CLOCK.mono_ns + 3899000000)
            self.now = replace(self.now, utc_ns=self.now.utc_ns - NS)
            self.assertIsNone(self.controller.update())
            self.assertIsNone(self.controller.next_wake_ns)

    def test_cached_advisory_tracks_growing_clock_uncertainty(self):
        # A 1s synthetic reply, then still-qualified clock uncertainty grows.
        # Neither the receiver nor location changes.
        def short_reply(raw, device):
            doc = answer(json.loads(raw))
            row = doc["availableSpectrumInquiryResponses"][0]
            row["availabilityExpireTime"] = "2000-01-01T12:00:01Z"
            return json.dumps(doc).encode()
        self.obs.policy = replace(self.obs.policy, max_clock_bound_ns=250_000_000)
        with patch.object(Provider, "post", side_effect=short_reply) as post:
            start = self.now.mono_ns
            first = self.controller.update()
            self.assertEqual(first.expires_boottime_ns, start + NS)
            self.advance(600_000_000)
            self.now = replace(self.now, bound_ns=250_000_000)
            shortened = self.controller.update()
            self.assertIsNotNone(shortened)
            self.assertEqual(shortened.generation, first.generation)
            self.assertEqual(shortened.expires_boottime_ns, start + 750_000_000)
            self.assertEqual(self.controller.next_wake_ns, start + 720_000_000)
            self.assertEqual(post.call_count, 1)
            self.assertFalse(shortened.may_transmit)
            self.advance(190_000_000)
            self.assertIsNone(self.controller.update())
            self.assertIsNone(self.controller.next_wake_ns)
            self.assertEqual(post.call_count, 2)

    def test_lost_during_request(self):
        def changed(raw, device):
            event()
            return self.send(raw)
        for event in (self.controller.revoke,
                      lambda: setattr(self, "site", replace(self.site, radio=replace(self.site.radio, radio=2))),
                      lambda: setattr(self, "site", replace(self.site, provider=replace(self.site.provider, serial="new"))),
                      lambda: self.obs.end("disconnected")):
            with patch.object(Provider, "post", side_effect=changed):
                self.assertIsNone(self.controller.update())

    def test_restart_replay_and_suspend(self):
        with patch.object(Provider, "post", self.send):
            a = self.controller.update()
        replay = json.dumps(answer(self.requests[0])).encode()
        new = Controller(self.obs, lambda *_: self.site, lambda: self.now.bound_ns)
        self.assertNotEqual(a.session, new.session)
        with patch.object(Provider, "post", return_value=replay):
            self.assertIsNone(new.update())
        self.advance(5 * NS)
        with patch.object(Provider, "post") as post:
            self.assertIsNone(self.controller.update())
            post.assert_not_called()

    def test_mutual_tls(self):
        with loopback_server() as (server, provider):
            self.site = replace(self.site, provider=provider)
            self.assertFalse(self.controller.update().may_transmit)
            self.controller.revoke()
            previous = []
            def store(req):
                previous.append(json.dumps(answer(req)).encode())
                return previous[0]
            server.reply = store
            self.assertFalse(self.controller.update().may_transmit)
            self.controller.revoke()
            self.assertIsNone(self.controller.update())
            def deny(req):
                doc = answer(req)
                doc["availableSpectrumInquiryResponses"][0]["response"]["responseCode"] = 101
                return json.dumps(doc).encode()
            server.reply = deny
            self.assertIsNone(self.controller.update())
            server.code = 403
            self.assertIsNone(self.controller.update())
            server.code = 200
            server.reply = lambda req: b'{'
            self.assertIsNone(self.controller.update())
