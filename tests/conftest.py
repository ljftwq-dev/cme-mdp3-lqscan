# -*- coding: utf-8 -*-
"""Load lqscan.py twice -- once on the numba fast path, once with LQSCAN_NO_NUMBA=1 (the pure-Python
fallback) -- so every test runs on both execution paths in a single pytest invocation."""
import csv
import importlib.util
import io
import itertools
import os
import sys
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LQSCAN = os.path.join(ROOT, "lqscan.py")


def _load(name, pure):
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


@pytest.fixture(scope="session", params=["numba", "pure"])
def lq(request):
    """The lqscan module, parametrized over its two execution paths."""
    pure = request.param == "pure"
    mod = _load("lqscan_" + request.param, pure)
    if not pure and not mod.HAVE_NUMBA:
        pytest.skip("numba is not importable in this environment")
    assert mod.HAVE_NUMBA is (not pure)
    return mod


def _read_csv(path):
    if not os.path.exists(path):
        return None
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


class Result:
    def __init__(self, rc, out, tag):
        self.rc = rc
        self.out = out
        self.tag = tag
        self.sec1 = _read_csv(os.path.join(out, tag + ".sec1.csv")) or []
        self.secid = _read_csv(os.path.join(out, tag + ".secid.csv")) or []
        self.ports = _read_csv(os.path.join(out, tag + ".ports.csv")) or []
        self.defs = _read_csv(os.path.join(out, tag + ".defs.csv"))
        run_txt = os.path.join(out, tag + ".run.txt")
        self.run = ""
        if os.path.exists(run_txt):                      # absent when main() bailed out early
            with open(run_txt, encoding="utf-8") as f:
                self.run = f.read()

    def row(self, sec_epoch, sid):
        """The single sec1 row for (sec_epoch, securityID); fails if there is not exactly one."""
        rows = [r for r in self.sec1 if int(r["sec_epoch"]) == sec_epoch and int(r["securityID"]) == sid]
        assert len(rows) == 1, "expected one row for (%d, %d), got %d" % (sec_epoch, sid, len(rows))
        return rows[0]

    def rows_for(self, sid):
        return [r for r in self.sec1 if int(r["securityID"]) == sid]


@pytest.fixture
def run(lq, monkeypatch, tmp_path):
    """Run lqscan.main() in-process on synthetic input and return a Result.

    run(data, *extra, suffix=".pcap", stdin=False, tag="t")
    """
    counter = itertools.count()

    def _run(data, *extra, suffix=".pcap", stdin=False, tag="t"):
        out = str(tmp_path / ("out-%d" % next(counter)))
        argv = ["lqscan.py", "--out", out, "--tag", tag, "--progress", "0"]
        if stdin:
            monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(data)))
            argv.insert(1, "-")
        else:
            path = tmp_path / ("input" + suffix)
            path.write_bytes(data)
            argv.insert(1, str(path))
        monkeypatch.setattr(sys, "argv", argv + list(extra))
        rc = lq.main()
        return Result(rc, out, tag)

    _run.module = lq                    # for tests that need to patch a module constant (e.g. CHUNK)
    return _run
