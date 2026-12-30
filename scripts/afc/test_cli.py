import unittest

from afc_poc import demo


class Demo(unittest.TestCase):
    def test_channel_five(self):
        value = demo("valid")
        self.assertEqual(value["channel"], 5)
        self.assertEqual(value["center_mhz"], 5975)
        self.assertEqual(value["request"]["occupied"], [5965, 5985])
        self.assertEqual(value["example_psd_dbm_per_mhz"], -4)
        self.assertEqual(value["example_eirp_dbm"], 9)
        self.assertFalse(value["may_transmit"])

    def test_denials_have_no_power(self):
        for case, reason in {"denied": "DENIED", "expired": "EXPIRED",
                             "gap": "NO_FULL_OCCUPIED_RANGE", "no-fix": "no-3d-fix"}.items():
            with self.subTest(case=case):
                value = demo(case)
                self.assertEqual(value["result"], reason)
                self.assertNotIn("example_eirp_dbm", value)
                self.assertFalse(value["may_transmit"])
                if case == "no-fix":
                    self.assertIsNone(value["request"])
