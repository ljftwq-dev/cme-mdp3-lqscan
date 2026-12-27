#!/usr/bin/env python3
"""Throughput of lqscan.py on a synthetic MDP 3.0 capture -- a method, not a trading day.

    python bench/bench_synth.py                                   # 1,000,000 messages, 50 instruments
    python bench/bench_synth.py --messages 300000 --repeat 1 --json out.json

Builds a classic (uncompressed) pcap of template-46/48 messages with made-up prices in a temporary
directory, loads lqscan.py in-process once per execution path (numba, and with LQSCAN_NO_NUMBA=1 the
pure-Python fallback) and times lqscan.main() on it: reading the pcap records through writing the
CSV files, measured with time.perf_counter() by this script (lqscan's own "wall" line has a 0.1 s
resolution and is not used).  The first run of the numba path includes the one-off JIT compilation,
so it is reported separately; "scan only" is the median of the further runs.

What the numbers do and do not show: the order flow is random (levels, actions, sizes and a slowly
drifting mid), so every part of the scanner is exercised -- link/UDP/SBE framing, the level-array
book, the per-second accumulation -- but the mix of a real capture is different (busier
instruments, bursts of one entry per message, more instruments), nothing is compressed and the
file is already in the page cache.  Compare the two paths and runs on one machine; do not read
the absolute value as a promise for a real file.
"""
import argparse
import contextlib
import importlib.util
import io
import json
import os
import platform
import random
import re
import statistics
import struct
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LQSCAN = os.path.join(os.path.dirname(HERE), "lqscan.py")
NS = 1_000_000_000
T0 = 1_700_000_000 * NS
TICK = 250_000_000                              # 0.25 in PRICE mantissa
MSGS_PER_PACKET = 12


def build_pcap(path, messages, instruments, seed):
    """Write the synthetic capture; returns the number of messages written."""
    rng = random.Random(seed)
    base = [100_000_000_000 + 10_000_000_000 * i for i in range(instruments)]     # 100.0, 110.0, ...
    rptseq = [0] * instruments
    t = T0
    n = 0
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))        # little-endian, microseconds, Ethernet
        while n < messages:
            payload = bytearray(struct.pack("<IQ", n // MSGS_PER_PACKET + 1, t))
            for _ in range(MSGS_PER_PACKET):
                if n >= messages:
                    break
                k = rng.randrange(instruments)
                t += rng.randint(10_000, 2_000_000)                              # 10 us .. 2 ms between messages
                rptseq[k] += 1
                if rng.random() < 0.05:                                          # a trade summary (48)
                    side = rng.choice((1, 2))
                    px = base[k] + (TICK if side == 2 else 0)
                    entry = struct.pack("<qiiIiBBI2x", px, rng.randint(1, 50), 1001 + k, rptseq[k], 1, side, 0, n)
                    body = struct.pack("<QBxx", t, 0) + struct.pack("<HB", 32, 1) + entry
                    payload += struct.pack("<HHHHH", 10 + len(body), 11, 48, 1, 13) + body
                else:                                                           # book updates (46)
                    if rng.random() < 0.1:
                        base[k] += rng.choice((-TICK, TICK))                    # the mid drifts
                    ne = rng.choice((1, 1, 2, 3))
                    entries = bytearray()
                    for _ in range(ne):
                        bid = rng.random() < 0.5
                        level = rng.randint(1, 10)
                        px = base[k] + ((level - 1) * -TICK if bid else TICK + (level - 1) * TICK)
                        action = rng.choices((0, 1, 2), (0.45, 0.35, 0.2))[0]    # New / Change / Delete
                        entries += struct.pack("<qiiIiBBBix", px, rng.randint(1, 200), 1001 + k, rptseq[k], 0,
                                               level, action, 0x30 if bid else 0x31, 0)
                    body = struct.pack("<QBxx", t, 0) + struct.pack("<HB", 32, ne) + entries
                    payload += struct.pack("<HHHHH", 10 + len(body), 11, 46, 1, 13) + body
                n += 1
            udp = struct.pack(">HHHH", 33333, 14310, 8 + len(payload), 0) + payload
            ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes([10, 0, 0, 1]),
                             bytes([239, 0, 0, 1])) + udp
            frame = bytes(12) + b"\x08\x00" + ip
            sec, usec = divmod(t, NS)
            f.write(struct.pack("<IIII", sec, usec // 1000, len(frame), len(frame)) + frame)
    return n


def load_lqscan(pure):
    """lqscan.py as a module, on the requested execution path (the env var is only read at import)."""
    name = "lqscan_pure" if pure else "lqscan_numba"
    saved = os.environ.get("LQSCAN_NO_NUMBA")
    if pure:
        os.environ["LQSCAN_NO_NUMBA"] = "1"
    else:
        os.environ.pop("LQSCAN_NO_NUMBA", None)
    try:
        spec = importlib.util.spec_from_file_location(name, LQSCAN)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        if saved is None:
            os.environ.pop("LQSCAN_NO_NUMBA", None)
        else:
            os.environ["LQSCAN_NO_NUMBA"] = saved
    return mod


def run_lqscan(mod, pcap, out):
    """One in-process lqscan.main(); returns the wall seconds measured here (around main(): reading the
    pcap records through writing the CSV files), the messages seen and the per-second rows.
    lqscan's own "wall" line has a 0.1 s resolution and is not used for the rate."""
    argv = ["lqscan.py", pcap, "--out", out, "--tag", "bench", "--progress", "0"]
    buf_out, buf_err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = argv
    t = time.perf_counter()
    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc = mod.main()
    finally:
        sys.argv = old_argv
    elapsed = time.perf_counter() - t
    text = buf_out.getvalue()
    if rc != 0:
        sys.exit("lqscan failed:\n%s\n%s" % (buf_err.getvalue(), text))
    msgs = int(re.search(r"^messages seen: (\d+)", text, re.M).group(1))
    rows = int(re.search(r"per-second rows: (\d+)", text).group(1))
    return elapsed, msgs, rows


def measure(mod, pcap, out, repeat):
    first, msgs, rows = run_lqscan(mod, pcap, out)          # numba: this one includes the JIT compilation
    later = [run_lqscan(mod, pcap, out)[0] for _ in range(repeat)]
    scan = statistics.median(later)
    return {"messages": msgs, "rows": rows, "first_run_s": round(first, 3), "later_runs_s": [round(w, 3) for w in later],
            "scan_only_s": round(scan, 3), "msgs_per_s": round(msgs / max(scan, 1e-9))}


def main():
    ap = argparse.ArgumentParser(description="lqscan throughput on a synthetic capture")
    ap.add_argument("--messages", type=int, default=1_000_000, help="messages in the capture (default 1000000)")
    ap.add_argument("--instruments", type=int, default=50, help="distinct SecurityIDs (default 50)")
    ap.add_argument("--repeat", type=int, default=3, help="timed runs per path after the first one; median is reported (default 3)")
    ap.add_argument("--pure-messages", type=int, default=0,
                    help="messages for the pure-Python path (default: a fifth of --messages; it is much slower)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", default="", help="also write the results to this file")
    args = ap.parse_args()

    try:
        import numba
        have_numba = numba is not None
    except Exception:
        have_numba = False
    import numpy
    info = {"python": platform.python_version(), "numpy": numpy.__version__,
            "numba": numba.__version__ if have_numba else None,
            "platform": platform.platform(), "machine": platform.machine(), "cpu_count": os.cpu_count(),
            "instruments": args.instruments, "seed": args.seed, "repeat": args.repeat,
            "msgs_per_packet": MSGS_PER_PACKET,
            "entries_per_message": "book messages: 1 entry (50%), 2 (25%), 3 (25%); 5% of all messages are trade summaries"}
    print("python %(python)s  numpy %(numpy)s  numba %(numba)s  %(cpu_count)s logical cpus" % info)
    print("%s %s" % (info["platform"], info["machine"]))

    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for pure in ([False] if have_numba else []) + [True]:
            n = (args.pure_messages or max(args.messages // 5, 1)) if pure else args.messages
            name = "pure (LQSCAN_NO_NUMBA=1)" if pure else "numba"
            pcap = os.path.join(tmp, "bench_pure.pcap" if pure else "bench_numba.pcap")
            written = build_pcap(pcap, n, args.instruments, args.seed)
            size = os.path.getsize(pcap)
            mod = load_lqscan(pure)
            if mod.HAVE_NUMBA is pure:
                sys.exit("lqscan ended up on the wrong execution path for %s" % name)
            res = measure(mod, pcap, os.path.join(tmp, "out_pure" if pure else "out_numba"), args.repeat)
            if res["messages"] != written:
                sys.exit("lqscan saw %d messages, the generator wrote %d" % (res["messages"], written))
            res.update(path=name, file_mb=round(size / 1e6, 1))
            results.append(res)
    print("%-24s %9s  %7s  %6s  %14s  %-24s  %9s  %10s"
          % ("path", "messages", "file MB", "rows", "first run (JIT)", "later runs", "scan only", "msgs/s"))
    for r in results:
        print("%-24s %9d  %7.1f  %6d  %11.2f s  %-24s  %7.2f s  %10.0f"
              % (r["path"], r["messages"], r["file_mb"], r["rows"], r["first_run_s"],
                 ", ".join("%.2f" % w for w in r["later_runs_s"]) or "-", r["scan_only_s"], r["msgs_per_s"]))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump({"environment": info, "results": results}, f, indent=2)
        print("results written to", args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
