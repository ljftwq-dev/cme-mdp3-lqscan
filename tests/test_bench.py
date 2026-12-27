# -*- coding: utf-8 -*-
"""Smoke test for bench/bench_synth.py: it must run on both execution paths and report what it measured.
The default sizes are for a real measurement; here everything is kept tiny."""
import json
import os
import subprocess
import sys


def test_bench_runs_and_reports_both_paths(tmp_path):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = tmp_path / "bench.json"
    cmd = [sys.executable, "-X", "utf8", os.path.join(root, "bench", "bench_synth.py"),
           "--messages", "2400", "--instruments", "4", "--repeat", "1", "--pure-messages", "1200", "--json", str(out)]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=900,
                       env=dict(os.environ, PYTHONUTF8="1"))
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    header = next(line for line in lines if line.startswith("path "))
    assert "scan only" in header and "msgs/s" in header
    results = json.loads(out.read_text(encoding="utf-8"))
    paths = [x["path"] for x in results["results"]]
    assert "pure (LQSCAN_NO_NUMBA=1)" in paths                         # the fallback path is always measured
    assert all(x["msgs_per_s"] > 0 and x["scan_only_s"] > 0 for x in results["results"])
    assert results["results"][-1]["messages"] == 1200                  # --pure-messages honoured
    assert results["environment"]["instruments"] == 4
