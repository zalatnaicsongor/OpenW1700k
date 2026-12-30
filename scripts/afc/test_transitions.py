"""Silence and cross-observation correlation regressions."""
import datetime as dt
import unittest
import gpsd_observer as g
import example as t


def clock_at(s):
    return g.ClockSample(t.NOW+s*t.Ns, 1000*t.Ns+s*t.Ns, 0)


def feed(o, s, **kw):
    now=clock_at(s)
    o.ingest(t.f.fixture_tpv(t.f.NOW+dt.timedelta(seconds=s-1), **kw), now)
    return now


def stable():
    o=g.Observer(t.POLICY); o.start()
    for s in (-2,-1,0): feed(o,s)
    return o,clock_at(0)


def simreply(req):
    return t.fixture_reply(req)


class Transitions(unittest.TestCase):
    def test_partial_sequence_does_not_span_silent_interval(self):
        o=g.Observer(t.POLICY); o.start()
        for s in (-65,-64,0): now=feed(o,s)
        self.assertIsNone(o.result(now).observed)
        for s in (1,2): now=feed(o,s)
        self.assertIsNotNone(o.result(now).observed)

    def test_stable_sequence_must_reacquire_after_silence(self):
        o,now=stable(); was=o.result(now)
        self.assertIsNotNone(was.observed)
        now=feed(o,60)
        self.assertIsNone(o.result(now).observed)
        for s in (61,62): now=feed(o,s)
        self.assertGreater(o.result(now).generation,was.generation)
        self.assertFalse(o.result(now).may_transmit)

    def test_other_observer_with_same_epoch_and_generation(self):
        first,now=stable(); second,_=stable()
        req=t.fixture_request(first,now); reply=simreply(req)
        self.assertTrue(t.fixture_calculate(first,now,req,reply).synthetic_metadata_valid)
        self.assertFalse(t.fixture_calculate(second,now,req,reply).synthetic_metadata_valid)

    def test_old_synthetic_reply_not_reused_for_later_observation(self):
        o,now=stable(); old=t.fixture_request(o,now); delayed=simreply(old)
        now=feed(o,1); new=t.fixture_request(o,now)
        self.assertFalse(t.fixture_calculate(o,now,new,delayed).synthetic_metadata_valid)
        self.assertTrue(t.fixture_calculate(o,now,new,simreply(new)).synthetic_metadata_valid)

if __name__ == '__main__': unittest.main(verbosity=2)
