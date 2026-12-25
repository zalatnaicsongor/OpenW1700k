#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged Linux/macOS endpoint test for TTL/hop-limit on a bridged UDP flow."""
import argparse
import collections
import ipaddress
import json
import secrets
import socket
import struct
import sys
import time

# Same size in both directions. The echo records the received TTL/hop-limit.
FRAME = struct.Struct("!8sQIBB42s")
PROBE = b"W17PROBE"
ECHO = b"W17REPLY"
HOPS = (1, 2, 64, 128)


def endpoint(value):
    ip = ipaddress.ip_address(value)
    if ip.is_multicast or ip.is_unspecified or str(ip) == "255.255.255.255":
        raise ValueError("use an explicit unicast endpoint")
    return ip


def fields(family):
    if family == socket.AF_INET6:
        return (socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT,
                socket.IPV6_UNICAST_HOPS, {socket.IPV6_HOPLIMIT})
    option = getattr(socket, "IP_RECVTTL", None)
    if option is None and sys.platform.startswith("linux"):
        option = 12  # Linux UAPI IP_RECVTTL, not exposed by older Pythons.
    if option is None:
        raise RuntimeError("IP_RECVTTL is unavailable on this platform")
    return (socket.IPPROTO_IP, option, socket.IP_TTL, {socket.IP_TTL, option})


def recv(sock, level, types):
    data, control, flags, _ = sock.recvmsg(FRAME.size + 1, socket.CMSG_SPACE(16))
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        return None, None
    for lev, kind, value in control:
        if lev == level and kind in types:
            if len(value) == 1:  # Darwin IPv4 can use one byte.
                return data, value[0]
            if len(value) == struct.calcsize("=i"):
                return data, struct.unpack("=i", value)[0]
    return data, None


def serve(sock, args, settings):
    level, _, setopt, types = settings
    stop = time.monotonic() + args.seconds
    while time.monotonic() < stop:
        try:
            data, seen = recv(sock, level, types)
        except (socket.timeout, ConnectionRefusedError):
            continue
        if data is None or len(data) != FRAME.size:
            continue
        tag, nonce, seq, hops, _, payload = FRAME.unpack(data)
        if tag != PROBE or hops not in HOPS:
            continue
        if seen is None:
            raise RuntimeError("kernel did not supply the received TTL/hop-limit")
        sock.setsockopt(level, setopt, hops)
        sock.send(FRAME.pack(ECHO, nonce, seq, hops, seen, payload))
    return 0


def probe(sock, args, settings):
    level, _, setopt, types = settings
    nonce, payload = secrets.randbits(64), secrets.token_bytes(42)
    # Keep one IP/UDP tuple. A unidirectional first-packet test misses
    # asymmetric and post-bind failures. No trial is sent without a reply
    # or timeout for the preceding one.
    stats = {h: collections.Counter(sent=0, matched=0, mismatch=0, lost=0)
             for h in HOPS}
    examples = []
    start = time.monotonic()
    stop = start + args.seconds
    warmup_end = start + min(5.0, args.seconds / 3)
    seq = samples = 0
    while time.monotonic() < stop:
        t = time.monotonic()
        warm = t < warmup_end
        hops = 64 if warm else HOPS[samples % len(HOPS)]
        if not warm:
            samples += 1
            stats[hops]["sent"] += 1
        sock.setsockopt(level, setopt, hops)
        sock.send(FRAME.pack(PROBE, nonce, seq, hops, 0, payload))
        received = False
        deadline = min(stop, t + 0.25)
        while time.monotonic() < deadline:
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                data, reverse = recv(sock, level, types)
            except (socket.timeout, ConnectionRefusedError):
                break
            if data is None or len(data) != FRAME.size:
                continue
            tag, rid, n, requested, forward, echo_payload = FRAME.unpack(data)
            if (tag, rid, n) != (ECHO, nonce, seq):
                continue  # Ignore delayed replies from earlier rounds.
            if reverse is None:
                raise RuntimeError("kernel did not supply the received TTL/hop-limit")
            if not warm:
                ok = requested == forward == reverse == hops and echo_payload == payload
                stats[hops]["matched" if ok else "mismatch"] += 1
                if not ok and len(examples) < 8:
                    examples.append(dict(seq=seq, sent=hops, forward=forward,
                                         reverse=reverse, payload_ok=echo_payload == payload))
            received = True
            break
        if not warm and not received:
            stats[hops]["lost"] += 1
        seq += 1
        # Absolute rate ceiling, even if the peer is on loopback.
        time.sleep(max(0, t + 1.0 / args.rate - time.monotonic()))
    passed = all(s["sent"] >= 3 and not s["mismatch"] and
                 s["matched"] >= max(3, (s["sent"] * 9 + 9) // 10)
                 for s in stats.values())
    print(json.dumps(dict(result="PASS" if passed else "FAIL_OR_INCONCLUSIVE",
                          local=sock.getsockname(), remote=sock.getpeername(),
                          udp_datagrams_sent=seq, post_warmup=stats, examples=examples,
                          hardware_offload_proven=False), indent=2))
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("probe", "echo"))
    parser.add_argument("--bind", type=endpoint, required=True, help="local endpoint IP")
    parser.add_argument("--peer", type=endpoint, required=True, help="opposite endpoint IP")
    parser.add_argument("--local-port", type=int, required=True)
    parser.add_argument("--peer-port", type=int, required=True)
    parser.add_argument("--seconds", type=float, default=30, help="wall-time limit (default 30)")
    parser.add_argument("--rate", type=int, default=80, help="max probes/s (default 80)")
    args = parser.parse_args()
    if (args.bind.version != args.peer.version or not 1 <= args.seconds <= 300 or
            not 1 <= args.rate <= 200 or
            any(not 1024 <= p <= 65535 for p in (args.local_port, args.peer_port))):
        parser.error("use same-family addresses, 1..300 seconds, 1..200 probes/s, ports 1024..65535")
    family = socket.AF_INET6 if args.bind.version == 6 else socket.AF_INET
    settings = fields(family)
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(settings[0], settings[1], 1)
        sock.bind((str(args.bind), args.local_port))
        # Neither role accepts wildcard peers, and echo is not an open reflector.
        sock.connect((str(args.peer), args.peer_port))
        sock.settimeout(0.25)
        return (probe if args.role == "probe" else serve)(sock, args, settings)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as err:
        sys.exit(str(err))
