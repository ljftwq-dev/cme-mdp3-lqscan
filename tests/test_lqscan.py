# -*- coding: utf-8 -*-
"""End-to-end tests for lqscan.py on synthetic MDP 3.0 captures (no real market data).

Every test using the `run` fixture runs twice: on the numba fast path and with
LQSCAN_NO_NUMBA=1 (pure-Python fallback); see conftest.py."""
import gzip
import importlib.util
import os
import struct
import subprocess
import sys

import pytest

from mdp_synth import (NS, T0, SID, I32NULL, I64NULL, AGGRESSOR_BUY, AGGRESSOR_SELL, CHANGE, DELETE, DELETE_FROM, DELETE_THRU,
                       NEW, NO_AGGRESSOR, OFFER, RESET, book, capture, entry46, entry48, frame, mdp_packet, message,
                       message54, trades, two_sided)

SEC0 = 1700000000                      # T0 in whole seconds (2023-11-14 22:13:20 UTC)
OTHER = 2002                           # a second made-up SecurityID


def pkt(t, *messages, seq=1):
    return (t, mdp_packet(seq, t, *messages))


# ------------------------------------------------------------------ per-second rows
def test_spread_columns_are_in_price_units(run):
    """1.00 spread held for one second -> tw_spread = 1 (price * seconds), avg_spread_px = 1."""
    r = run(capture(pkt(T0, two_sided(T0)), pkt(T0 + 5 * NS, book(T0 + 5 * NS, entry46(100.0, 12, action=CHANGE, rptseq=2)), seq=2)))
    row = r.row(SEC0, SID)
    assert row["valid_ns"] == "1000000000"
    assert row["tw_spread"] == "1"
    assert row["avg_spread_px"] == "1"


def test_time_weighted_spread_averages_within_a_second(run):
    pcap = capture(
        pkt(T0, two_sided(T0)),
        pkt(T0 + NS // 4, book(T0 + NS // 4, entry46(101.5, 10, action=CHANGE, etype=OFFER, rptseq=2)), seq=2),
        pkt(T0 + 2 * NS, book(T0 + 2 * NS, entry46(101.5, 11, action=CHANGE, etype=OFFER, rptseq=3)), seq=3))
    rows = run(pcap).rows_for(SID)
    assert [r["sec_epoch"] for r in rows] == [str(SEC0), str(SEC0 + 2)]
    first = rows[0]
    assert (first["n_msgs"], first["n_entries"], first["n_l1_changes"]) == ("2", "3", "3")
    assert first["valid_ns"] == "1000000000"
    assert first["tw_spread"] == "1.375"          # 1.00 for 0.25 s + 1.50 for 0.75 s
    assert first["avg_spread_px"] == "1.375"
    assert (first["bid1_px"], first["ask1_px"], first["ask1_sz"]) == ("100.0", "101.5", "10")
    assert (rows[1]["valid_ns"], rows[1]["tw_spread"], rows[1]["avg_spread_px"]) == ("0", "", "")
    assert rows[1]["time_utc"] == "2023-11-14 22:13:22"


def test_last_row_stops_at_its_second_boundary(run):
    """An instrument's last row used to absorb everything up to the end of the capture."""
    pcap = capture(
        pkt(T0, two_sided(T0)),
        pkt(T0 + 10 * NS, book(T0 + 10 * NS, entry46(100.0, 12, action=CHANGE, rptseq=2)), seq=2),
        pkt(T0 + 3700 * NS, book(T0 + 3700 * NS, entry46(50.0, 5, sid=OTHER)), seq=3))
    r = run(pcap)
    last = r.row(SEC0 + 10, SID)
    assert last["valid_ns"] == "1000000000"
    assert (last["tw_spread"], last["avg_spread_px"]) == ("1", "1")
    assert len(r.rows_for(SID)) == 2


def test_last_row_stops_at_the_end_of_the_capture(run):
    """No packet for the instrument after 0.2 s and the capture ends at 0.7 s -> 0.5 s of validity."""
    pcap = capture(pkt(T0 + NS // 5, two_sided(T0 + NS // 5)), pkt(T0 + 7 * NS // 10, book(T0 + 7 * NS // 10, entry46(50.0, 5, sid=OTHER)), seq=2))
    row = run(pcap).row(SEC0, SID)
    assert row["valid_ns"] == "500000000"
    assert (row["tw_spread"], row["avg_spread_px"]) == ("0.5", "1")


def test_seconds_without_messages_produce_no_row(run):
    pcap = capture(pkt(T0, two_sided(T0)), pkt(T0 + 5 * NS, book(T0 + 5 * NS, entry46(100.0, 12, action=CHANGE, rptseq=2)), seq=2))
    rows = run(pcap).rows_for(SID)
    assert [r["sec_epoch"] for r in rows] == [str(SEC0), str(SEC0 + 5)]     # seconds 1..4 are absent


def test_empty_book_side_is_an_empty_field(run):
    quoted = book(T0, entry46(100.0, 10), entry46(101.0, 10, etype=OFFER))                 # two-sided
    unasked = book(T0 + NS, entry46(101.0, 10, action=DELETE, etype=OFFER, rptseq=2))      # ask side gone
    rows = run(capture(pkt(T0, quoted), pkt(T0 + NS, unasked, seq=2))).rows_for(SID)
    assert (rows[0]["ask1_px"], rows[0]["ask1_sz"], rows[0]["depth_ask5"], rows[0]["valid_ns"]) == ("101.0", "10", "10", "1000000000")
    assert (rows[1]["bid1_px"], rows[1]["bid1_sz"]) == ("100.0", "10")
    assert (rows[1]["ask1_px"], rows[1]["ask1_sz"], rows[1]["depth_ask5"]) == ("", "0", "0")
    assert (rows[1]["valid_ns"], rows[1]["tw_spread"], rows[1]["avg_spread_px"]) == ("0", "", "")


def test_book_level_mechanics(run):
    pcap = capture(
        pkt(T0, book(T0, entry46(100.0, 10, level=1), entry46(99.0, 20, level=2), entry46(98.0, 40, level=3),
                     entry46(101.0, 10, level=1, etype=OFFER), entry46(102.0, 30, level=2, etype=OFFER))),
        pkt(T0 + NS, book(T0 + NS, entry46(100.0, 0, level=1, action=DELETE, rptseq=2)), seq=2),
        pkt(T0 + 2 * NS, book(T0 + 2 * NS, entry46(99.0, 0, level=1, action=DELETE_THRU, rptseq=3)), seq=3),
        pkt(T0 + 3 * NS, book(T0 + 3 * NS, entry46(103.0, 7, level=3, action=NEW, etype=OFFER, rptseq=4),
                              entry46(101.0, 0, level=1, action=DELETE_FROM, etype=OFFER, rptseq=4)), seq=4))
    rows = run(pcap).rows_for(SID)
    assert len(rows) == 4
    assert [(r["bid1_px"], r["bid1_sz"], r["depth_bid5"]) for r in rows] == [
        ("100.0", "10", "70"), ("99.0", "20", "60"), ("98.0", "40", "40"), ("98.0", "40", "40")]   # delete L1 shifts up, delete-thru L1 drops 99
    assert [(r["ask1_px"], r["depth_ask5"]) for r in rows] == [("101.0", "40"), ("101.0", "40"), ("101.0", "40"), ("", "0")]
    assert [r["valid_ns"] for r in rows] == ["1000000000"] * 3 + ["0"]


def test_levels_option_caps_book_depth(run):
    pcap = capture(pkt(T0, book(T0, entry46(100.0, 10, level=1), entry46(99.0, 20, level=2), entry46(98.0, 40, level=3))))
    row = run(pcap, "--levels", "2").row(SEC0, SID)
    assert (row["depth_bid5"], row["bid1_px"]) == ("30", "100.0")
    assert run(pcap).row(SEC0, SID)["depth_bid5"] == "70"


# ------------------------------------------------------------------ trade summary (48)
def test_trade_summary_counts_only_new_trades(run):
    msg = trades(T0, entry48(100.25, 5, aggressor=AGGRESSOR_BUY, trade_id=1),
                 entry48(100.5, 3, aggressor=AGGRESSOR_SELL, trade_id=2),
                 entry48(100.25, 5, aggressor=NO_AGGRESSOR, action=CHANGE, trade_id=1))       # adjustment: not a trade
    r = run(capture(pkt(T0, msg)))
    row = r.row(SEC0, SID)
    assert (row["n_trades"], row["volume"], row["buy_volume"], row["sell_volume"]) == ("2", "8", "5", "3")
    assert (row["n_msgs"], row["n_entries"], row["bid1_px"], row["ask1_px"]) == ("1", "0", "", "")
    s = r.secid[0]
    assert (s["n_trades"], s["volume"], s["trade_px_min"], s["trade_px_max"], s["trade_px_last"]) == ("2", "8", "100.25", "100.5", "100.5")
    assert "48 trade entries: 2" in r.run


# ------------------------------------------------------------------ capacity, filters, labels
def test_full_security_id_table_drops_entries_and_says_so(run):
    sids = range(1, 8002)                                      # one more than MAXSEC
    entries = [entry46(100.0, 1, sid=s) for s in sids]
    chunks = [entries[i:i + 255] for i in range(0, len(entries), 255)]
    packets = [pkt(T0 + k * NS, book(T0 + k * NS, *c), seq=k + 1) for k, c in enumerate(chunks)]   # one message per packet
    r = run(capture(*packets))
    assert "distinct SecurityIDs tracked: 8000" in r.run
    assert "entries dropped (SecurityID table cap 8000): 1" in r.run
    assert len(r.secid) == 8000
    assert all(s["securityID"] != "8001" for s in r.secid)   # the one that did not fit


def test_ports_range_secids_filter_and_mbo_skip(run):
    pcap = capture(
        (T0, mdp_packet(1, T0, two_sided(T0), message(47, T0, [])), 14310),
        (T0 + NS, mdp_packet(1, T0 + NS, trades(T0 + NS, entry48(100.5, 3, aggressor=AGGRESSOR_BUY))), 14312),
        (T0 + 2 * NS, mdp_packet(1, T0 + 2 * NS, book(T0 + 2 * NS, entry46(99.0, 7, level=5, rptseq=3))), 14998),
        (T0 + 2 * NS, mdp_packet(1, T0 + 2 * NS, message(47, T0 + 2 * NS, [])), 14999),
        (T0 + 3 * NS, mdp_packet(2, T0 + 3 * NS, book(T0 + 3 * NS, entry46(50.0, 5, sid=OTHER))), 14310))
    r = run(pcap, "--ports", "14310,14312", "--secids", str(SID))
    assert [(p["dst_port_or_99999_other"], p["template_id"], p["n_messages"]) for p in r.ports] == [
        ("14310", "46", "2"), ("14310", "47", "1"), ("14312", "48", "1")]     # 46 on 14310: the quote and OTHER's bid
    assert "udp packets parsed: 3" in r.run and "47 MBO skipped: 1" in r.run
    assert "entries excluded by --secids: 1" in r.run
    assert [s["securityID"] for s in r.secid] == [str(SID)]
    assert r.row(SEC0 + 1, SID)["n_trades"] == "1"
    assert r.row(SEC0, SID)["depth_bid5"] == "10"          # the level-5 bid on port 14998 was filtered out
    assert r.row(SEC0, SID)["tw_spread"] == "1"
    everything = run(pcap)
    assert [(p["dst_port_or_99999_other"], p["template_id"], p["n_messages"]) for p in everything.ports] == [
        ("14310", "46", "2"), ("14310", "47", "1"), ("14312", "48", "1"), ("14998", "46", "1"),
        ("99999", "47", "1")]                               # ports above 14998 are lumped together as "other"
    assert "47 MBO skipped: 2" in everything.run
    assert everything.row(SEC0 + 2, SID)["depth_bid5"] == "17"
    assert sorted(s["securityID"] for s in everything.secid) == [str(SID), str(OTHER)]


def test_names_csv_labels_secid_rows(run, tmp_path):
    names = tmp_path / "names.csv"
    names.write_text("securityID,symbol\n%d,ZZZ6\n" % SID, encoding="utf-8")
    r = run(capture(pkt(T0, two_sided(T0))), "--names", str(names))
    assert (r.secid[0]["securityID"], r.secid[0]["symbol"]) == (str(SID), "ZZZ6")


def test_max_packets_stops_early(run):
    pcap = capture(pkt(T0, two_sided(T0)), pkt(T0 + NS, book(T0 + NS, entry46(100.0, 12, action=CHANGE, rptseq=2)), seq=2))
    r = run(pcap, "--max-packets", "1")
    assert "pcap records: 1" in r.run
    assert len(r.rows_for(SID)) == 1


# ------------------------------------------------------------------ capture formats
@pytest.mark.parametrize("linktype,endian,nano,vlan", [
    (1, "<", False, None), (1, ">", False, None), (1, "<", True, None), (1, ">", True, None),
    (1, "<", False, 7), (101, "<", False, None), (113, "<", False, None), (276, "<", False, None)])
def test_link_layers_and_pcap_flavours(run, linktype, endian, nano, vlan):
    pcap = capture(pkt(T0, two_sided(T0)), pkt(T0 + NS, book(T0 + NS, entry46(100.0, 12, action=CHANGE, rptseq=2)), seq=2),
                   linktype=linktype, endian=endian, nano=nano, vlan=vlan)
    row = run(pcap).row(SEC0, SID)
    assert (row["bid1_px"], row["ask1_px"], row["valid_ns"], row["tw_spread"]) == ("100.0", "101.0", "1000000000", "1")


def test_gzip_input_and_stdin(run):
    pcap = capture(pkt(T0, two_sided(T0)))
    assert run(gzip.compress(pcap), suffix=".gz").row(SEC0, SID)["ask1_px"] == "101.0"
    assert run(pcap, stdin=True).row(SEC0, SID)["ask1_px"] == "101.0"


def test_zstd_input(run):
    zstandard = pytest.importorskip("zstandard")
    pcap = capture(pkt(T0, two_sided(T0)))
    row = run(zstandard.ZstdCompressor().compress(pcap), suffix=".zst").row(SEC0, SID)
    assert row["ask1_px"] == "101.0"


def test_rejects_non_pcap_input(run):
    pcapng = struct.pack("<IHHiIII", 0x0A0D0D0A, 2, 4, 0, 0, 65535, 1) + bytes(64)
    r = run(pcapng)
    assert r.rc == 2 and not r.sec1
    too_short = run(b"\xa1\xb2\xc3\xd4")
    assert too_short.rc == 2


def test_cli_entry_point(tmp_path):
    """`python lqscan.py ...` as the README shows it, including the error exit codes."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(root, "lqscan.py")
    env = {k: v for k, v in os.environ.items() if k != "LQSCAN_NO_NUMBA"}
    env["PYTHONUTF8"] = "1"
    have_numba = importlib.util.find_spec("numba") is not None

    def call(*args, data=None, pure=False):
        env_ = dict(env, LQSCAN_NO_NUMBA="1") if pure else env
        proc = subprocess.run([sys.executable, "-X", "utf8", script, *args], input=data, capture_output=True,
                              timeout=600, env=env_)
        proc.stdout = proc.stdout.decode("utf-8", "replace")
        proc.stderr = proc.stderr.decode("utf-8", "replace")
        return proc

    helped = call("--help")
    assert helped.returncode == 0 and "LO,HI" in helped.stdout and "--secids" in helped.stdout
    pcap = capture(pkt(T0, two_sided(T0)))
    path = tmp_path / "tiny.pcap"
    path.write_bytes(pcap)
    out = tmp_path / "lqout"
    ok = call(str(path), "--out", str(out), "--progress", "0")
    assert ok.returncode == 0, ok.stderr
    assert ("numba=True" in ok.stderr) == have_numba and "per-second rows: 1" in ok.stdout
    assert os.path.exists(os.path.join(out, "tiny.sec1.csv"))          # default tag = file name
    stdin = call("-", "--out", str(out), "--tag", "fromstdin", "--progress", "0", data=pcap, pure=True)
    assert stdin.returncode == 0 and "numba=False" in stdin.stderr
    assert os.path.exists(os.path.join(out, "fromstdin.run.txt"))
    bad = call("-", "--out", str(out), data=b"not a pcap file at all, really not")
    assert bad.returncode == 2 and "not a pcap file" in bad.stderr
    pcapng = call("-", "--out", str(out), data=struct.pack("<I", 0x0A0D0D0A) + bytes(64))
    assert pcapng.returncode == 2 and "pcapng is not supported" in pcapng.stderr
    assert "--dedup" in helped.stdout and "--fill" in helped.stdout


# ------------------------------------------------------------------ duplicates, gaps (RptSeq)
def duplicated_capture():
    """One instrument's messages, with the quote message and the trade message each captured twice
    (as happens when the A and the B feed of a channel end up in the same file)."""
    quote = two_sided(T0)                                                   # RptSeq 1, two entries
    resize = book(T0 + NS, entry46(100.0, 12, action=CHANGE, rptseq=2))      # RptSeq 2
    trade = trades(T0 + 2 * NS, entry48(100.5, 3, aggressor=AGGRESSOR_BUY, trade_id=74, rptseq=3),      # low byte 74 == 'J'
                   entry48(100.5, 2, aggressor=AGGRESSOR_SELL, trade_id=330, rptseq=3))  # 330 = 0x14A, low byte 74
    return capture(pkt(T0, quote), pkt(T0 + NS, resize, seq=2),
                   pkt(T0 + 3 * NS // 2, quote, seq=3),                       # the quote message again
                   pkt(T0 + 2 * NS, trade, seq=4),
                   pkt(T0 + 5 * NS // 2, trade, seq=5))                       # the trade message again


def test_duplicates_are_counted_but_still_applied_by_default(run):
    r = run(duplicated_capture())
    assert "duplicate entries seen (same RptSeq again: A/B feeds or retransmission): 4   skipped by --dedup: 0 (off)   RptSeq gaps (lost messages or templates not decoded): 0" in r.run
    assert [row["n_msgs"] for row in r.rows_for(SID)] == ["1", "2", "2"]     # quote | resize + replay | trade + replay
    assert r.row(SEC0 + 2, SID)["n_trades"] == "4"                            # both trades applied twice
    assert r.secid[0]["n_msgs"] == "5"


def test_dedup_skips_entries_whose_rptseq_was_already_applied(run):
    r = run(duplicated_capture(), "--dedup")
    assert "dedup: on" in r.run
    assert "duplicate entries seen (same RptSeq again: A/B feeds or retransmission): 4   skipped by --dedup: 4   RptSeq gaps (lost messages or templates not decoded): 0" in r.run
    rows = r.rows_for(SID)
    assert [row["n_msgs"] for row in rows] == ["1", "1", "1"]
    assert [row["n_entries"] for row in rows] == ["2", "1", "0"]              # both entries of one message share its RptSeq
    assert (rows[2]["n_trades"], rows[2]["volume"], rows[2]["buy_volume"], rows[2]["sell_volume"]) == ("2", "5", "3", "2")
    assert (rows[1]["bid1_sz"], rows[1]["valid_ns"], rows[1]["tw_spread"]) == ("12", "1000000000", "1")   # clock not moved back
    assert r.secid[0]["n_trades"] == "2"


def test_rptseq_gap_is_counted_and_is_not_a_duplicate(run):
    pcap = capture(pkt(T0, two_sided(T0)), pkt(T0 + NS, book(T0 + NS, entry46(100.0, 12, action=CHANGE, rptseq=4)), seq=2))
    r = run(pcap, "--dedup")
    assert "skipped by --dedup: 0   RptSeq gaps (lost messages or templates not decoded): 1" in r.run   # 2 and 3 never arrived; 4 is applied
    assert r.row(SEC0 + 1, SID)["bid1_sz"] == "12"


def test_book_reset_starts_the_sequence_over_and_only_that_does(run):
    """After a weekly reset the RptSeq starts again at 1 with a 'J' book-reset entry.  Only that entry
    restarts the sequence; any other RptSeq at or below the last one is a replay, RptSeq 1 included."""
    pcap = capture(
        pkt(T0, two_sided(T0)),
        pkt(T0 + NS, book(T0 + NS, entry46(100.0, 12, action=CHANGE, rptseq=2)), seq=2),
        pkt(T0 + 2 * NS, book(T0 + 2 * NS, entry46(0, 0, etype=RESET, rptseq=1)), seq=3),           # book reset, RptSeq starts over
        pkt(T0 + 2 * NS, book(T0 + 2 * NS, entry46(99.0, 7, rptseq=2)), seq=4),
        pkt(T0 + 3 * NS, trades(T0 + 3 * NS, entry48(98.0, 1, aggressor=AGGRESSOR_BUY, rptseq=1)), seq=5))   # a replay: skipped
    r = run(pcap, "--dedup")
    assert "duplicate entries seen (same RptSeq again: A/B feeds or retransmission): 1   skipped by --dedup: 1   RptSeq gaps" in r.run
    assert "RptSeq gaps (lost messages or templates not decoded): 0" in r.run
    rows = r.rows_for(SID)
    assert (rows[2]["bid1_px"], rows[2]["bid1_sz"], rows[2]["ask1_px"]) == ("99.0", "7", "")     # old ask gone, new bid in
    assert len(rows) == 3                                                             # the skipped message leaves no row
    assert "messages seen: 5" in r.run


def test_book_reset_ends_the_validity_at_once(run):
    """After a 'J' reset the book is empty: no two-sided time may be credited until quotes are back.
    (The spread state used to survive the reset, so the reset's own row showed valid_ns > 0.)"""
    pcap = capture(pkt(T0, two_sided(T0)),
                   pkt(T0 + 2 * NS, book(T0 + 2 * NS, entry46(0, 0, etype=RESET, rptseq=1)), seq=2),
                   pkt(T0 + 5 * NS, book(T0 + 5 * NS, entry46(100.0, 10, rptseq=2), entry46(101.0, 10, etype=OFFER, rptseq=2)), seq=3))
    rows = run(pcap).rows_for(SID)
    assert [r["sec_epoch"] for r in rows] == [str(SEC0), str(SEC0 + 2), str(SEC0 + 5)]
    assert (rows[0]["valid_ns"], rows[0]["tw_spread"]) == ("1000000000", "1")          # the second before the reset
    assert (rows[1]["bid1_px"], rows[1]["ask1_px"], rows[1]["valid_ns"], rows[1]["tw_spread"]) == ("", "", "0", "")
    assert (rows[2]["bid1_px"], rows[2]["ask1_px"], rows[2]["valid_ns"]) == ("100.0", "101.0", "0")   # last packet of the file


# ------------------------------------------------------------------ chunking
def test_message_counter_survives_chunk_boundaries(run, monkeypatch):
    """The message counter used to restart with every 64 MiB chunk, so the first message of a new
    chunk could pass for one already counted.  Cut right after the first record."""
    packets = [pkt(T0, two_sided(T0)),
               pkt(T0 + NS, book(T0 + NS, entry46(100.0, 12, action=CHANGE, rptseq=2)), seq=2),
               pkt(T0 + 2 * NS, book(T0 + 2 * NS, entry46(100.0, 13, action=CHANGE, rptseq=3)), seq=3)]
    monkeypatch.setattr(run.module, "CHUNK", 24 + 16 + len(frame(packets[0][1])))   # file header + exactly one record
    r = run(capture(*packets))
    assert [row["n_msgs"] for row in r.rows_for(SID)] == ["1", "1", "1"]
    assert r.secid[0]["n_msgs"] == "3"


# ------------------------------------------------------------------ instrument definitions (54)
@pytest.mark.parametrize("block,version", [(224, 13), (216, 9)])
def test_instrument_definition_fields_and_maturity(run, block, version):
    msg = message54(symbol="ZZZ6", group="ZZ", asset="ZZ", year=2026, month=12, tick=0.25, display_factor=1.0,
                    multiplier=50, open_interest=123456, cleared=789, block=block, version=version)
    r = run(capture(pkt(T0, msg), pkt(T0 + NS, two_sided(T0 + NS), seq=2)))
    assert "instrument definitions (54) stored: 1" in r.run
    assert len(r.defs) == 1
    d = r.defs[0]
    assert (d["securityID"], d["symbol"], d["group"], d["asset"], d["maturity"]) == (str(SID), "ZZZ6", "ZZ", "ZZ", "2026-12")
    assert (d["tick"], d["display_factor"], d["contract_multiplier"], d["open_interest"], d["cleared_volume"]) == (
        "0.25", "1.0", "50", "123456", "789")
    assert (d["update_action"], r.secid[0]["symbol"]) == ("65", "ZZZ6")      # 'A' = Add; the definition labels secid.csv


def test_maturity_of_weekly_and_dated_contracts(run):
    r = run(capture(pkt(T0, message54(sid=SID, month=11, week=3), message54(sid=OTHER, month=12, day=15))))
    assert {d["securityID"]: d["maturity"] for d in r.defs} == {str(SID): "2026-11-W3", str(OTHER): "2026-12-15"}


def test_last_instrument_definition_per_security_wins(run):
    r = run(capture(pkt(T0, message54(symbol="OLDZ6"), message54(symbol="NEWZ6", update_action="M", open_interest=42))))
    assert [(d["symbol"], d["open_interest"], d["update_action"]) for d in r.defs] == [("NEWZ6", "42", "77")]


def test_null_fields_of_an_instrument_definition_are_empty(run):
    msg = message54(multiplier=I32NULL, tick=I64NULL, display_factor=I64NULL)
    d = run(capture(pkt(T0, msg))).defs[0]
    assert (d["tick"], d["display_factor"], d["contract_multiplier"], d["open_interest"], d["cleared_volume"]) == ("", "", "", "", "")


def test_full_definition_table_drops_rows_and_says_so(run):
    defs = [message54(sid=s) for s in range(1, 8002)]                        # one more than DEFMAX
    chunks = [defs[i:i + 200] for i in range(0, len(defs), 200)]
    packets = [(T0 + k, mdp_packet(k + 1, T0 + k, *c)) for k, c in enumerate(chunks)]   # one packet per 200 definitions
    r = run(capture(*packets))
    assert "instrument definitions (54) stored: 8000   definitions dropped (cap 8000): 1" in r.run
    assert len(r.defs) == 8000


# ------------------------------------------------------------------ --fill: rows for quiet seconds
def test_fill_adds_rows_for_the_seconds_without_messages(run):
    pcap = capture(pkt(T0, two_sided(T0)), pkt(T0 + 3 * NS, book(T0 + 3 * NS, entry46(100.0, 12, action=CHANGE, rptseq=2)), seq=2))
    sparse = run(pcap)
    assert [r["sec_epoch"] for r in sparse.rows_for(SID)] == [str(SEC0), str(SEC0 + 3)]     # seconds 1 and 2 absent
    assert "rows added by --fill: 0" in sparse.run
    dense = run(pcap, "--fill")
    assert "fill: on" in dense.run and "rows added by --fill: 2" in dense.run
    rows = dense.rows_for(SID)
    assert [r["sec_epoch"] for r in rows] == [str(SEC0 + k) for k in range(4)]
    for k in (1, 2):
        r = rows[k]                                    # quiet second: no activity, quote carried forward
        assert (r["n_msgs"], r["n_entries"], r["n_trades"], r["volume"], r["n_l1_changes"]) == ("0", "0", "0", "0", "0")
        assert (r["bid1_px"], r["ask1_px"], r["bid1_sz"], r["ask1_sz"], r["depth_bid5"], r["depth_ask5"]) == (
            "100.0", "101.0", "10", "10", "10", "10")
        assert (r["valid_ns"], r["tw_spread"], r["avg_spread_px"]) == ("1000000000", "1", "1")
        assert r["time_utc"] == "2023-11-14 22:13:2%d" % k
    assert rows[3]["bid1_sz"] == "12"                  # the real row after the gap keeps its own values
    assert rows[3]["n_l1_changes"] == "1"


def test_fill_keeps_the_row_order_and_carries_an_empty_side(run):
    pcap = capture(
        pkt(T0, two_sided(T0)),                                                           # A, second 0
        pkt(T0 + NS, book(T0 + NS, entry46(50.0, 5, sid=OTHER)), seq=2),                  # B, second 1
        pkt(T0 + 2 * NS, book(T0 + 2 * NS, entry46(101.0, 10, action=DELETE, etype=OFFER, rptseq=2)), seq=3),  # A, ask gone
        pkt(T0 + 4 * NS, book(T0 + 4 * NS, entry46(100.0, 12, action=CHANGE, rptseq=3)), seq=4))                # A, second 4
    rows = run(pcap, "--fill").sec1
    assert [(int(r["sec_epoch"]) - SEC0, r["securityID"]) for r in rows] == [
        (0, str(SID)), (1, str(SID)), (1, str(OTHER)), (2, str(SID)), (3, str(SID)), (4, str(SID))]
    quiet = rows[4]                                   # A's second 3: ask side empty -> no validity, empty ask
    assert (quiet["n_msgs"], quiet["ask1_px"], quiet["valid_ns"], quiet["tw_spread"], quiet["avg_spread_px"]) == (
        "0", "", "0", "", "")
    assert (quiet["bid1_px"], quiet["bid1_sz"], quiet["depth_ask5"]) == ("100.0", "10", "0")
