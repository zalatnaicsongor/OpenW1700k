#!/usr/bin/env python3
"""Walk a synthetic 20 MHz channel through a GPSD/AFC calculation."""
import argparse
import json
import time

import gpsd_observer as gpsd


def demo(case):
    # The fixture and its response generator are not imported by the real reader.
    import example

    results = []

    def calculate(observer, result):
        if result.observed is None:
            return
        req = example.fixture_request(observer, example.CLOCK)
        reply = example.fixture_reply(req)
        response = example.oracle.item(reply)
        low, high = req.metadata["occupied"]
        center = (low + high) // 2
        response["availableFrequencyInfo"] = [
            example.oracle.range_item(low, center, -2),
            example.oracle.range_item(center, high, -4),
        ]
        if case == "denied":
            response["response"]["responseCode"] = 1
        elif case == "expired":
            response["availabilityExpireTime"] = "1999-12-31T23:59:59Z"
        elif case == "gap":
            response["availableFrequencyInfo"][0]["frequencyRange"]["highFrequency"] -= 1
        outcome = example.fixture_calculate(observer, example.CLOCK, req, reply)
        output = {"source": "synthetic-gpsd", "request": req.metadata,
                  "channel": (center - 5950) // 5, "center_mhz": center,
                  "result": outcome.reason, "may_transmit": False}
        if outcome.synthetic_metadata_valid:
            output["example_psd_dbm_per_mhz"] = outcome.example_psd_dbm_mhz
            output["example_eirp_dbm"] = round(outcome.example_total_dbm, 3)
        results.append(output)

    items = example.records()
    if case == "no-fix":
        items[-1] = {"class": "TPV", "device": example.f.DEVICE, "mode": 1}
    _, history = example.run_socket(items, during=calculate)
    if results:
        return results[-1]
    # The final callback is disconnection. Report why no request preceded it.
    return {"source": "synthetic-gpsd", "request": None,
            "result": history[-2].reason if len(history) > 1 else history[-1].reason,
            "may_transmit": False}


def observe(args):
    from provider import clock as sample

    generation_state = None

    def publish(result):
        nonlocal generation_state
        state = (result.generation, result.reason)
        if state != generation_state:
            print(json.dumps({"generation": result.generation, "status": result.reason,
                              "stable_fix": result.observed is not None,
                              "may_transmit": False}), flush=True)
            generation_state = state

    def clock():
        if args.utc_error_ms is None or not hasattr(time, "CLOCK_BOOTTIME"):
            return gpsd.ClockSample(time.time_ns(), time.monotonic_ns(), None)
        return sample(args.utc_error_ms * 10**6)

    # These are diagnostic thresholds, not AFC location accuracy requirements.
    policy = gpsd.Policy(args.device, 5*10**9, 250*10**6, 5., 5., 50., 100.)
    try:
        gpsd.poll_local(gpsd.Observer(policy), clock, publish, timeout_s=5)
    except KeyboardInterrupt:
        return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    sim = commands.add_parser("demo", help="run a private loopback GPSD fixture; requires no receiver")
    sim.add_argument("--case", choices=("valid", "denied", "expired", "gap", "no-fix"), default="valid")
    poll = commands.add_parser("observe", help="show status, not coordinates, from local gpsd:2947")
    poll.add_argument("--device", required=True, help="exact device path reported by gpsd")
    poll.add_argument("--utc-error-ms", type=int, help="independently measured clock error bound (0–250 ms)")
    args = parser.parse_args()
    if args.command == "demo":
        print(json.dumps(demo(args.case), sort_keys=True))
    else:
        if not args.device or args.utc_error_ms is not None and not 0 <= args.utc_error_ms <= 250:
            parser.error("device must be nonempty and clock error, if supplied, must be 0–250 ms")
        observe(args)


if __name__ == "__main__":
    main()
