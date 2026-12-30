"""Socket, observation and mock response regressions."""
import datetime as dt
import math
import unittest
import gpsd_observer as g
import gpsd_fixture as f
import example_response as oracle
from example import (CLOCK, NOW, Ns, fixture_request, fixture_reply,
                     fixture_calculate, records, run_socket)


class FocusedGPSD(unittest.TestCase):
    def assert_never_authority(self, observer, history):
        self.assertTrue(history)
        self.assertTrue(all(not r.may_transmit and not r.readiness.may_transmit
                            and not r.readiness.metadata_ready for r in history))
        self.assertIsNone(observer.result(CLOCK).observed)

    def test_pipeline_and_eof(self):
        requests, receipts = [], []
        def during(o, r):
            if r.observed is not None:
                request = fixture_request(o, CLOCK)
                self.assertIsNotNone(request)
                self.assertEqual(request.metadata["locationInput"]["altHAE"], 50.)
                requests.append(request)
                reply = fixture_reply(request)
                oracle.item(reply)["availableFrequencyInfo"] = [
                    oracle.range_item(5965, 5975, -2.), oracle.range_item(5975, 5985, -4.)]
                receipts.append(fixture_calculate(o, CLOCK, request, reply))
        observer, h = run_socket(records(), fragment=True, during=during)
        self.assertEqual(len(receipts), 1)
        self.assertTrue(receipts[0].synthetic_metadata_valid)
        self.assertFalse(receipts[0].may_transmit)
        self.assertEqual(receipts[0].example_psd_dbm_mhz, -4.)
        self.assertAlmostEqual(receipts[0].example_total_dbm,
                               min(9., -4. + 10*math.log10(20)))
        self.assertEqual(fixture_calculate(observer, CLOCK, requests[0], fixture_reply(requests[0])).reason,
                         "OBSERVATION_REVOKED")
        self.assert_never_authority(observer, h)

    def test_synthetic_reply_denials(self):
        def during(o, r):
            if r.observed is None:
                return
            req = fixture_request(o, CLOCK)
            reply = fixture_reply(req)
            self.assertEqual(fixture_calculate(o, CLOCK, req, reply, region="HU").reason,
                             "NO_STANDARD_POWER_IN_FIXTURE")
            oracle.item(reply)["response"]["responseCode"] = 1
            self.assertEqual(fixture_calculate(o, CLOCK, req, reply).reason, "DENIED")
            reply = fixture_reply(req)
            oracle.item(reply)["availabilityExpireTime"] = "2000-01-01T11:59:59Z"
            self.assertEqual(fixture_calculate(o, CLOCK, req, reply).reason, "EXPIRED")
            reply = fixture_reply(req)
            oracle.item(reply)["availableFrequencyInfo"] = [oracle.range_item(5965, 5975)]
            self.assertEqual(fixture_calculate(o, CLOCK, req, reply).reason,
                             "NO_FULL_OCCUPIED_RANGE")
        o, h = run_socket(records(), during=during)
        self.assert_never_authority(o, h)

    def test_duplicate_epoch_not_fresh(self):
        a,b,c = records()
        o,h = run_socket([a,a,b])
        self.assertFalse(any(r.observed for r in h))
        self.assert_never_authority(o,h)

    def test_conflicting_epoch_revokes(self):
        a,b,c=records()
        o,h=run_socket([a,b,c,dict(c,lat=0.1)])
        self.assertTrue(any(r.observed for r in h))
        self.assertTrue(any(r.reason=="conflicting-epoch" for r in h))
        self.assert_never_authority(o,h)

    def test_no_fix_revokes_request(self):
        req=[]
        def during(o,r):
            if r.observed:
                req.append(fixture_request(o,CLOCK))
            elif req:
                self.assertEqual(fixture_calculate(o,CLOCK,req[0],oracle.base_reply()).reason,
                                 "OBSERVATION_REVOKED")
        o,h=run_socket(records()+[{"class":"TPV","device":f.DEVICE,"mode":1}],during=during)
        self.assertTrue(any(r.reason=="no-3d-fix" for r in h))
        self.assert_never_authority(o,h)

    def test_split_partial_and_cross_device(self):
        a,b,c=records()
        x=dict(a);del x["lat"]
        y=dict(b);del y["lon"]
        z=dict(c,device="OTHER-SYNTHETIC-DEVICE")
        o,h=run_socket([x,y,z])
        self.assertFalse(any(r.observed for r in h))
        self.assertTrue(any(r.reason=="source-mismatch" for r in h))
        self.assert_never_authority(o,h)

    def test_stale_future_and_clock(self):
        for obj,target in [
            (f.fixture_tpv(f.NOW-dt.timedelta(seconds=10)),"stale-or-future-epoch"),
            (f.fixture_tpv(f.NOW+dt.timedelta(seconds=1)),"stale-or-future-epoch")]:
            o,h=run_socket([obj])
            self.assertTrue(any(r.reason==target for r in h))
            self.assert_never_authority(o,h)
        o,h=run_socket(records(),clock=g.ClockSample(NOW,20*Ns,None))
        self.assertTrue(any(r.reason=="clock-unverified" for r in h))
        self.assertFalse(any(r.observed for r in h))
        self.assert_never_authority(o,h)

    def test_height_refs_and_uncertainty(self):
        items=records(altMSL=17.)
        for x in items: del x["altHAE"]
        def during(o,r):
            if r.observed:
                self.assertIsNone(r.observed.alt_hae)
                self.assertEqual(r.observed.alt_msl,17.)
                self.assertFalse(r.readiness.metadata_ready)
        o,h=run_socket(items,during=during)
        self.assertTrue(any(r.observed for r in h))
        self.assert_never_authority(o,h)
        items=records()
        for x in items:del x["epv"]
        o,h=run_socket(items)
        self.assertFalse(any(r.observed for r in h))
        self.assert_never_authority(o,h)

    def test_movement_and_generation(self):
        o,h=run_socket(records()+[f.fixture_tpv(f.NOW-dt.timedelta(milliseconds=500),lat=1.)])
        stable=[r for r in h if r.observed is not None]
        self.assertTrue(stable)
        self.assertTrue(any(r.generation>stable[-1].generation and not r.observed for r in h))
        self.assert_never_authority(o,h)

    def test_device_event_and_version(self):
        o,h=run_socket(records()+[{"class":"DEVICE","path":f.DEVICE}])
        self.assertTrue(any(r.reason=="device-event" for r in h))
        self.assert_never_authority(o,h)
        o,h=run_socket(records(),version=dict(f.VERSION,proto_major=99))
        self.assertFalse(any(r.observed for r in h))
        self.assert_never_authority(o,h)

    def test_reconnect_old_epoch_and_expiry(self):
        o,h=run_socket(records())
        o,h=run_socket(records(),observer=o)
        self.assertTrue(any(r.reason=="out-of-order-epoch" for r in h))
        self.assertFalse(any(r.observed for r in h))
        self.assert_never_authority(o,h)
        def during(o,r):
            if r.observed:
                req=fixture_request(o,CLOCK)
                later=g.ClockSample(NOW+5*Ns,25*Ns,0)
                self.assertIsNone(o.result(later).observed)
                self.assertEqual(fixture_calculate(o,later,req,oracle.base_reply()).reason,
                                 "OBSERVATION_REVOKED")
        o,h=run_socket(records(),during=during)
        self.assert_never_authority(o,h)

    def test_test_only_request_marker(self):
        # Even a complete source-only shape for another named device cannot
        # invoke the deliberately synthetic, incompatible request.
        o=g.Observer(g.Policy("/dev/future-physical-source",5*Ns,1000000,5.,5.,50.,100.))
        o.start()
        self.assertIsNone(fixture_request(o,CLOCK))
        o.end("test-ended")
