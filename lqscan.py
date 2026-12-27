#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lqscan.py -- CME MDP 3.0 (Globex) pcap scanner for liquidity-clock metrics.

Decodes template 46 (MDIncrementalRefreshBook, MBPO) and 48 (trade summary), skips
everything else (notably 47 = MBO) as fast as possible.  Maintains a level-array book
per security and emits SMALL aggregates only (per-second per-instrument rows), so no
raw market data ever leaves the VM.

Usage (on the lab VM, inside the venv):
    python lqscan.py FILE.pcap.zst [--out DIR] [--tag NAME] [--ports LO,HI] [--dedup] [--fill]
    python lqscan.py -                       < FILE.pcap.zst        # stdin
    zstd -dc FILE.pcap.zst | python lqscan.py -                     # if zstandard is missing
    --ports takes an inclusive range: the A and B feeds of a channel sit on neighbouring ports
    (e.g. 14310 and 14311), so a range that covers both counts every message twice unless --dedup
    is given.  --dedup skips entries whose RptSeq was already applied; without it they are counted.
    --fill writes a row for every quiet second between an instrument's first and last row.

Outputs (CSV) in --out:
    TAG.sec1.csv    one row per (second, SecurityID) *that has at least one message*: message/
                    entry/trade counts, volume, last top-of-book quote, depth sums,
                    time-weighted spread, validity.  Seconds without messages produce no row
                    unless --fill is given.
    TAG.secid.csv   per-SecurityID summary (trade price range etc. -> identify the contract)
    TAG.ports.csv   packet counts by (UDP dst port, template id)
    TAG.defs.csv    instrument definitions (template 54), last one per SecurityID, if any
    TAG.run.txt     run summary (see README for every column and its units)

Layout facts (templates_FixBinary.xml, schema id=1 version=13, little endian):
    Packet header (12 bytes): SequenceNumber u32 @0, SendingTime u64 @4 (ns since epoch)
    MsgSize u16 | blockLength u16, templateId u16, schemaId u16, version u16
    46/48 root (11 bytes): TransactTime u64 @0, MatchEventIndicator u8 @8, pad 2
    NoMDEntries: blockLength u16 (=32), numInGroup u8, then num x 32-byte entries
    46 entry: Px i64@0 (1e-9), Size i32@8, SecurityID i32@12, RptSeq u32@16, NOrders i32@20,
              Level u8@24, Action u8@25, EntryType u8@26 (char), TradeableSize i32@27
    48 entry: Px i64@0, Size i32@8, SecurityID i32@12, RptSeq u32@16, NOrders i32@20,
              AggressorSide u8@24 (1 buy, 2 sell), Action u8@25, TradeID u32@26
    54 root (224 bytes, 216 before schema v10): see store_def for the offsets that are read
    MDUpdateAction: 0 New, 1 Change, 2 Delete, 3 DeleteThru, 4 DeleteFrom, 5 Overlay
    EntryType (book): '0' bid, '1' offer, 'J' book reset, E/F implied, w/x market best
"""
import argparse
import csv
import heapq
import os
import struct
import sys
import time

if os.environ.get("LQSCAN_NO_NUMBA"):
    HAVE_NUMBA = False
    _njit = None
else:
    try:
        from numba import njit as _njit
        HAVE_NUMBA = True
    except Exception:  # pragma: no cover
        _njit = None
        HAVE_NUMBA = False
if _njit is None:
    def _njit(f):
        return f

import numpy as np

NS = 1000000000
I64NULL = 9223372036854775807
I32NULL = 2147483647
MAXSEC = 8000            # distinct SecurityIDs tracked
DEFMAX = 8000            # instrument-definition rows (template 54) kept
HS = 32768               # hash table size (power of two)
MAXROWS = 1200000        # per-second rows kept
CHUNK = 64 * 1024 * 1024
MAXPKT = 4 * 1024 * 1024

# row layout of R (int64) -- see write_row
C_SEC, C_SID, C_MSG, C_ENT, C_TRD, C_VOL, C_BVOL, C_SVOL, C_B1P, C_A1P, C_B1S, C_A1S, C_DB, C_DA, C_VALID, C_L1 = range(16)
NCOL = 16


# ------------------------------------------------------------------ byte readers
@_njit
def u16(b, o):
    return int(b[o]) | (int(b[o + 1]) << 8)


@_njit
def be16(b, o):                      # network byte order (Ethernet / IP / UDP headers)
    return (int(b[o]) << 8) | int(b[o + 1])


@_njit
def u32(b, o):
    return u16(b, o) | (u16(b, o + 2) << 16)


@_njit
def u64(b, o):
    return u32(b, o) | (u32(b, o + 4) << 32)


@_njit
def i32(b, o):
    v = u16(b, o) | (u16(b, o + 2) << 16)
    if v >= 2147483648:
        return np.int64(v - 4294967296)
    return np.int64(v)


@_njit
def i64(b, o):
    return u32(b, o) | (u32(b, o + 4) << 32)   # int64 wrap == two's complement


# ------------------------------------------------------------------ book / state
@_njit
def get_idx(hkey, hval, nsec, sid, keep, kn):
    """Map SecurityID -> instrument index.  Returns -2 for instruments excluded by --secids
    (cached in the same hash table so later lookups are O(1)), -1 when the table is full."""
    h = ((sid * 48611) ^ (sid // 1000)) & (HS - 1)
    while True:
        k = hkey[h]
        if k == sid:
            return hval[h]
        if k == -1:
            if kn > 0:
                ok = 0
                for j in range(kn):
                    if keep[j] == sid:
                        ok = 1
                        break
                if ok == 0:
                    hkey[h] = sid
                    hval[h] = -2
                    return -2
            if nsec[0] >= MAXSEC:
                return -1
            i = nsec[0]
            hkey[h] = sid
            hval[h] = i
            nsec[0] = i + 1
            return i
        h = (h + 1) & (HS - 1)


@_njit
def store_def(m, buf, dsym, dgrp, dasset, dnum, nd):
    """Template 54 (MDInstrumentDefinitionFuture54): root block at m+10 (224 bytes; 216 before
    schema v10 -- every offset read here is below 216, so both lengths decode the same way)."""
    r = nd[0]
    if r >= dsym.shape[0]:
        return
    b = m + 10
    for j in range(20):
        c = int(buf[b + 35 + j])
        dsym[r, j] = c if 32 <= c < 127 else 0
    for j in range(6):
        c = int(buf[b + 23 + j])
        dgrp[r, j] = c if 32 <= c < 127 else 0
        c = int(buf[b + 29 + j])
        dasset[r, j] = c if 32 <= c < 127 else 0
    dnum[r, 0] = i32(buf, b + 55)              # SecurityID
    dnum[r, 1] = u16(buf, b + 71)              # MaturityMonthYear: YEAR u16 (full year, e.g. 2026)
    dnum[r, 2] = int(buf[b + 73])              # month (1..12)
    dnum[r, 3] = int(buf[b + 74])              # day (1..31, 255 = none)
    dnum[r, 10] = int(buf[b + 75])             # week (1..5 for weekly contracts, 255 = none)
    dnum[r, 4] = i64(buf, b + 91)              # MinPriceIncrement mantissa (1e-9)
    dnum[r, 5] = i64(buf, b + 99)              # DisplayFactor mantissa (1e-9)
    dnum[r, 6] = i32(buf, b + 199)             # ContractMultiplier
    dnum[r, 7] = i32(buf, b + 157)             # OpenInterestQty (may be NULL)
    dnum[r, 8] = i32(buf, b + 161)             # ClearedVolume
    dnum[r, 9] = int(buf[b + 5])               # SecurityUpdateAction
    nd[0] = r + 1


@_njit
def clear_book(i, bpx, bsz, apx, asz):
    for j in range(bpx.shape[1]):
        bpx[i, j] = 0
        bsz[i, j] = 0
        apx[i, j] = 0
        asz[i, j] = 0


@_njit
def apply_entry(i, side, level, action, px, sz, bpx, bsz, apx, asz):
    L = bpx.shape[1]
    if side == 0:
        P = bpx[i]
        Z = bsz[i]
    else:
        P = apx[i]
        Z = asz[i]
    k = level - 1
    if k < 0:
        k = 0
    if k >= L:
        return
    if action == 0:                      # New: insert at level k
        j = L - 1
        while j > k:
            P[j] = P[j - 1]
            Z[j] = Z[j - 1]
            j -= 1
        P[k] = px
        Z[k] = sz
    elif action == 1 or action == 5:     # Change / Overlay
        if px != 0 and px != I64NULL:
            P[k] = px
        Z[k] = sz
    elif action == 2:                    # Delete level k
        j = k
        while j < L - 1:
            P[j] = P[j + 1]
            Z[j] = Z[j + 1]
            j += 1
        P[L - 1] = 0
        Z[L - 1] = 0
    elif action == 3:                    # DeleteThru: drop levels 1..k+1
        sh = k + 1
        j = 0
        while j < L - sh:
            P[j] = P[j + sh]
            Z[j] = Z[j + sh]
            j += 1
        j = L - sh
        while j < L:
            P[j] = 0
            Z[j] = 0
            j += 1
    elif action == 4:                    # DeleteFrom: drop levels >= k+1
        j = k
        while j < L:
            P[j] = 0
            Z[j] = 0
            j += 1


@_njit
def write_row(i, sid, cur_sec, acc_msg, acc_ent, acc_trd, acc_vol, acc_bvol, acc_svol,
              acc_valid, acc_tw, acc_l1, bpx, bsz, apx, asz, R, RF, nrow, cnt):
    r = nrow[0]
    if r < R.shape[0]:
        dk = min(5, bpx.shape[1])
        db = 0
        da = 0
        for j in range(dk):
            db += bsz[i, j]
            da += asz[i, j]
        R[r, C_SEC] = cur_sec[i]
        R[r, C_SID] = sid
        R[r, C_MSG] = acc_msg[i]
        R[r, C_ENT] = acc_ent[i]
        R[r, C_TRD] = acc_trd[i]
        R[r, C_VOL] = acc_vol[i]
        R[r, C_BVOL] = acc_bvol[i]
        R[r, C_SVOL] = acc_svol[i]
        R[r, C_B1P] = bpx[i, 0]
        R[r, C_A1P] = apx[i, 0]
        R[r, C_B1S] = bsz[i, 0]
        R[r, C_A1S] = asz[i, 0]
        R[r, C_DB] = db
        R[r, C_DA] = da
        R[r, C_VALID] = acc_valid[i]
        R[r, C_L1] = acc_l1[i]
        RF[r, 0] = acc_tw[i]
        nrow[0] = r + 1
    else:
        cnt[7] += 1
    acc_msg[i] = 0
    acc_ent[i] = 0
    acc_trd[i] = 0
    acc_vol[i] = 0
    acc_bvol[i] = 0
    acc_svol[i] = 0
    acc_valid[i] = 0
    acc_tw[i] = 0.0
    acc_l1[i] = 0


@_njit
def tick(i, sid, t, cur_sec, t_prev, cur_spread, two_sided, acc_valid, acc_tw,
         acc_msg, acc_ent, acc_trd, acc_vol, acc_bvol, acc_svol, acc_l1,
         bpx, bsz, apx, asz, R, RF, nrow, cnt):
    """Advance the clock of instrument i to time t (ns). Returns nothing.
    cur_spread is in 1e-9 price units and dt in ns, so spread * dt * 1e-18 is price * seconds;
    acc_tw accumulates exactly that (the time-weighted spread)."""
    s = t // NS
    if cur_sec[i] < 0:
        cur_sec[i] = s
        t_prev[i] = t
        return
    if s > cur_sec[i]:
        # close the old second at its boundary (quote state is unchanged since t_prev)
        dt = (cur_sec[i] + 1) * NS - t_prev[i]
        if dt > 0 and two_sided[i] != 0:
            acc_valid[i] += dt
            acc_tw[i] += float(cur_spread[i]) * float(dt) * 1e-18
        write_row(i, sid, cur_sec, acc_msg, acc_ent, acc_trd, acc_vol, acc_bvol, acc_svol,
                  acc_valid, acc_tw, acc_l1, bpx, bsz, apx, asz, R, RF, nrow, cnt)
        cur_sec[i] = s
        t_prev[i] = s * NS
        # fall through: the interval [second start, t) belongs to the new second with the
        # current (pre-update) quote state, because no event for i happened in between
    dt = t - t_prev[i]
    if dt > 0 and two_sided[i] != 0:
        acc_valid[i] += dt
        acc_tw[i] += float(cur_spread[i]) * float(dt) * 1e-18
    t_prev[i] = t


@_njit
def refresh_top(i, cur_spread, two_sided, bpx, bsz, apx, asz):
    bp = bpx[i, 0]
    ap = apx[i, 0]
    if bp > 0 and ap > 0:
        two_sided[i] = 1
        cur_spread[i] = ap - bp
    else:
        two_sided[i] = 0
        cur_spread[i] = 0


# ------------------------------------------------------------------ main kernel
@_njit
def scan_chunk(buf, roff, rlen, linktype, port_lo, port_hi,
               hkey, hval, nsec, bpx, bsz, apx, asz, mark,
               cur_sec, t_prev, cur_spread, two_sided,
               acc_msg, acc_ent, acc_trd, acc_vol, acc_bvol, acc_svol, acc_valid, acc_tw, acc_l1,
               R, RF, nrow,
               s_msg, s_ent, s_trd, s_vol, s_bvol, s_svol, s_pxmin, s_pxmax, s_pxlast,
               s_tfirst, s_tlast, s_l1min, s_l1max,
               pt, cnt, t_end, msgn, last_seq, seq_msg, dedup,
               keep, kn, dsym, dgrp, dasset, dnum, nd):
    msgno = msgn[0]                          # message counter, carried across chunks (see the end)
    for r in range(roff.shape[0]):
        cnt[0] += 1
        o = roff[r]
        n = rlen[r]
        # ---- link layer -> IPv4
        if linktype == 1:                      # Ethernet
            if n < 34:
                continue
            et = be16(buf, o + 12)
            o2 = o + 14
            if et == 0x8100 or et == 0x88A8:
                et = be16(buf, o2 + 2)
                o2 += 4
            if et != 0x0800:
                continue
        elif linktype == 101:                  # raw IP
            o2 = o
        elif linktype == 113:                  # Linux SLL
            if n < 20:
                continue
            o2 = o + 16
        elif linktype == 276:                  # Linux SLL2
            if n < 24:
                continue
            o2 = o + 20
        else:
            continue
        if o + n - o2 < 20:
            continue
        ihl = (int(buf[o2]) & 15) * 4
        if int(buf[o2 + 9]) != 17:             # UDP only
            continue
        tot = be16(buf, o2 + 2)
        u = o2 + ihl
        dport = be16(buf, u + 2)
        if port_lo > 0 and (dport < port_lo or dport > port_hi):
            continue
        ulen = be16(buf, u + 4)
        p = u + 8
        pend = o2 + tot
        if ulen >= 8 and u + ulen < pend:
            pend = u + ulen
        if pend > o + n:
            pend = o + n
        if pend - p < 12:
            continue
        cnt[1] += 1
        st = u64(buf, p + 4)                   # SendingTime (ns since epoch)
        if st > t_end[0]:
            t_end[0] = st
        pi = dport - 14000
        if pi < 0 or pi >= 999:
            pi = 999
        # ---- messages
        m = p + 12
        while m + 2 <= pend:
            size = u16(buf, m)
            if size < 10 or m + size > pend:
                cnt[6] += 1
                break
            tmpl = u16(buf, m + 4)
            pt[pi, tmpl & 255] += 1
            cnt[2] += 1
            if tmpl == 46 or tmpl == 48:
                blk = u16(buf, m + 2)
                gblk = u16(buf, m + 21)
                ne = int(buf[m + 23])
                if blk != 11 or gblk != 32 or m + 24 + 32 * ne > pend:
                    cnt[6] += 1
                    break
                t = u64(buf, m + 10)           # TransactTime
                msgno += 1
                e = m + 24
                for k in range(ne):
                    sid = i32(buf, e + 12)
                    i = get_idx(hkey, hval, nsec, sid, keep, kn)
                    if i == -2:
                        cnt[8] += 1                  # entry excluded by --secids
                    elif i == -1:
                        cnt[10] += 1                 # SecurityID table full: entry dropped
                    if i >= 0:
                        # ---- RptSeq bookkeeping: every message for an instrument carries the next RptSeq,
                        # and all of its entries share it.  A RptSeq at or below the last applied one is
                        # the same message again (A and B feeds captured together, or a retransmission);
                        # 'J' book resets always pass and start the sequence over.  seq_msg holds the
                        # message number that set last_seq (negated if that copy was a duplicate), which
                        # is how "next entry of this message" is told from "old message".
                        dup = 0
                        if seq_msg[i] == -msgno:
                            dup = 1                  # later entry of a message already judged a duplicate
                        elif seq_msg[i] != msgno:    # first entry for this instrument in this message
                            et = int(buf[e + 26])
                            rs = u32(buf, e + 16)
                            ls = last_seq[i]
                            if ls > 0 and rs <= ls and not (tmpl == 46 and et == 74):
                                dup = 1              # the same message again ('J' resets: template 46 only --
                                                     # byte 26 of a trade entry is the low byte of its TradeID)
                            else:
                                if ls > 0 and rs > ls + 1:
                                    cnt[13] += 1     # RptSeq gap: messages for this instrument were missed
                                last_seq[i] = rs
                            seq_msg[i] = -msgno if dup else msgno
                        if dup:
                            cnt[11] += 1             # duplicate entry seen
                            if dedup:
                                cnt[12] += 1         # ... and skipped (--dedup)
                                e += 32
                                continue
                        if s_tfirst[i] == 0 or t < s_tfirst[i]:
                            s_tfirst[i] = t
                        if t > s_tlast[i]:
                            s_tlast[i] = t
                        tick(i, sid, t, cur_sec, t_prev, cur_spread, two_sided, acc_valid, acc_tw,
                             acc_msg, acc_ent, acc_trd, acc_vol, acc_bvol, acc_svol, acc_l1,
                             bpx, bsz, apx, asz, R, RF, nrow, cnt)
                        if mark[i] != msgno:          # count the message AFTER closing the old second
                            mark[i] = msgno
                            acc_msg[i] += 1
                            s_msg[i] += 1
                        if tmpl == 46:
                            cnt[3] += 1
                            s_ent[i] += 1
                            acc_ent[i] += 1
                            et = int(buf[e + 26])
                            action = int(buf[e + 25])
                            level = int(buf[e + 24])
                            px = i64(buf, e)
                            sz = i32(buf, e + 8)
                            if sz == I32NULL or sz < 0:
                                sz = 0
                            if px == I64NULL or px < -9000000000000000000:   # null price (INT64_MAX or INT64_MIN)
                                px = 0
                            if et == 74:                       # 'J' book reset
                                clear_book(i, bpx, bsz, apx, asz)
                                refresh_top(i, cur_spread, two_sided, bpx, bsz, apx, asz)   # empty book: no valid quote
                            elif et == 48 or et == 49:         # '0' bid / '1' offer
                                b0 = bpx[i, 0]
                                a0 = apx[i, 0]
                                bs0 = bsz[i, 0]
                                as0 = asz[i, 0]
                                apply_entry(i, 0 if et == 48 else 1, level, action, px, sz,
                                            bpx, bsz, apx, asz)
                                if b0 != bpx[i, 0] or a0 != apx[i, 0] or bs0 != bsz[i, 0] or as0 != asz[i, 0]:
                                    acc_l1[i] += 1
                                if px > 0:
                                    if s_l1min[i] == 0 or px < s_l1min[i]:
                                        s_l1min[i] = px
                                    if px > s_l1max[i]:
                                        s_l1max[i] = px
                                refresh_top(i, cur_spread, two_sided, bpx, bsz, apx, asz)
                            # other entry types (implied E/F, market best w/x): ignored
                        else:
                            action = int(buf[e + 25])
                            if action == 0:
                                sz = i32(buf, e + 8)
                                if sz == I32NULL or sz < 0:
                                    sz = 0
                                ag = int(buf[e + 24])
                                cnt[5] += 1
                                s_trd[i] += 1
                                acc_trd[i] += 1
                                s_vol[i] += sz
                                acc_vol[i] += sz
                                if ag == 1:
                                    s_bvol[i] += sz
                                    acc_bvol[i] += sz
                                elif ag == 2:
                                    s_svol[i] += sz
                                    acc_svol[i] += sz
                                px = i64(buf, e)
                                if px > 0 and px != I64NULL:
                                    s_pxlast[i] = px
                                    if s_pxmin[i] == 0 or px < s_pxmin[i]:
                                        s_pxmin[i] = px
                                    if px > s_pxmax[i]:
                                        s_pxmax[i] = px
                    e += 32
            elif tmpl == 47:
                cnt[4] += 1
            elif tmpl == 54:
                blk = u16(buf, m + 2)
                if blk >= 216 and m + 10 + blk <= pend:     # 224 since schema v10, 216 before
                    if nd[0] < dsym.shape[0]:
                        store_def(m, buf, dsym, dgrp, dasset, dnum, nd)
                        cnt[9] += 1
                    else:
                        cnt[14] += 1                        # definition table full: row dropped
            m += size
        # end messages
    # end packets
    msgn[0] = msgno


@_njit
def flush_end(cur_sec, t_prev, cur_spread, two_sided, acc_msg, acc_ent, acc_trd, acc_vol,
              acc_bvol, acc_svol, acc_valid, acc_tw, acc_l1, bpx, bsz, apx, asz,
              R, RF, nrow, cnt, hkey, hval, nsec, t_end):
    for h in range(HS):
        if hkey[h] != -1 and hval[h] >= 0:
            i = hval[h]
            sid = hkey[h]
            if sid > 2147483647:
                sid -= 4294967296
            if cur_sec[i] >= 0:
                # the last row covers its own second only: stop at the second boundary, or at
                # the last packet seen (SendingTime), whichever comes first
                dt = min(t_end[0], (cur_sec[i] + 1) * NS) - t_prev[i]
                if dt > 0 and two_sided[i] != 0:
                    acc_valid[i] += dt
                    acc_tw[i] += float(cur_spread[i]) * float(dt) * 1e-18
                write_row(i, sid, cur_sec, acc_msg, acc_ent, acc_trd, acc_vol, acc_bvol, acc_svol,
                          acc_valid, acc_tw, acc_l1, bpx, bsz, apx, asz, R, RF, nrow, cnt)


# ------------------------------------------------------------------ I/O helpers
def open_input(path):
    if path == "-":
        fh = sys.stdin.buffer
        raw_name = "stdin"
    else:
        fh = open(path, "rb")
        raw_name = path
    if raw_name.endswith(".zst"):
        try:
            import zstandard
        except Exception:
            sys.stderr.write("zstandard not installed: use  zstd -dc FILE | python lqscan.py -\n")
            raise
        fh = zstandard.ZstdDecompressor().stream_reader(fh, read_across_frames=True)
    elif raw_name.endswith(".gz"):
        import gzip
        fh = gzip.GzipFile(fileobj=fh)
    return fh, raw_name


def fmt_time(ns):
    if ns <= 0:
        return "-"
    s = int(ns // NS)
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(s)) + (".%09d" % (ns % NS))


def main():
    ap = argparse.ArgumentParser(description="CME MDP 3.0 pcap scanner (templates 46/48) -> per-second CSV")
    ap.add_argument("input", help="pcap / pcap.zst / pcap.gz file, or '-' for stdin")
    ap.add_argument("--out", default="lqout", help="output directory (default ./lqout)")
    ap.add_argument("--tag", default="", help="prefix for output files (default: input file name)")
    ap.add_argument("--ports", default="", help="UDP destination ports to keep, as LO,HI (inclusive range; default all)")
    ap.add_argument("--levels", type=int, default=10, help="book depth to maintain (default 10)")
    ap.add_argument("--max-packets", type=int, default=0, help="stop after N pcap records (smoke test)")
    ap.add_argument("--max-seconds", type=float, default=0, help="wall-clock safety limit")
    ap.add_argument("--progress", type=int, default=250000, help="print progress every N packets (0=off)")
    ap.add_argument("--secids", default="", help="comma list of SecurityIDs to track (others are only counted)")
    ap.add_argument("--names", default="", help="CSV with columns securityID,symbol (e.g. a previous TAG.defs.csv) for labels")
    ap.add_argument("--dedup", action="store_true",
                    help="skip entries whose RptSeq was already applied (same message seen on the A and B feed, "
                         "or retransmitted); without it duplicates are only counted")
    ap.add_argument("--fill", action="store_true",
                    help="also write a row for every second without messages between an instrument's first and last "
                         "row (quote carried forward, counts 0)")
    args = ap.parse_args()

    fh, raw_name = open_input(args.input)
    hdr = fh.read(24)
    if len(hdr) < 24:
        sys.stderr.write("input too short\n")
        return 2
    magic = hdr[:4]
    if magic == bytes.fromhex("d4c3b2a1"):
        endian, nano = "<", False
    elif magic == bytes.fromhex("a1b2c3d4"):
        endian, nano = ">", False
    elif magic == bytes.fromhex("4d3cb2a1"):
        endian, nano = "<", True
    elif magic == bytes.fromhex("a1b23c4d"):
        endian, nano = ">", True
    elif magic == bytes.fromhex("0a0d0d0a"):
        sys.stderr.write("pcapng is not supported; convert with: editcap -F pcap in.pcapng out.pcap\n")
        return 2
    else:
        sys.stderr.write("not a pcap file (magic %s)\n" % magic.hex())
        return 2
    linktype = struct.unpack(endian + "I", hdr[20:24])[0]
    tag = args.tag or os.path.basename(raw_name).split(".")[0]
    os.makedirs(args.out, exist_ok=True)

    port_lo = port_hi = 0
    if args.ports:
        pl = sorted(int(x) for x in args.ports.split(",") if x.strip())
        port_lo, port_hi = pl[0], pl[-1]
    L = max(1, min(args.levels, 50))
    keep = np.array(sorted(int(x) for x in args.secids.split(",") if x.strip()), dtype=np.int32)
    names = {}
    if args.names:
        with open(args.names, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row.get("securityID") and row.get("symbol"):
                    names[int(row["securityID"])] = row["symbol"]

    # ---- state
    hkey = np.full(HS, -1, dtype=np.int64)
    hval = np.full(HS, -1, dtype=np.int64)
    nsec = np.zeros(1, dtype=np.int64)
    i64a = lambda *s: np.zeros(s, dtype=np.int64)
    f64a = lambda *s: np.zeros(s, dtype=np.float64)
    u8a = lambda *s: np.zeros(s, dtype=np.uint8)
    bpx, bsz, apx, asz = i64a(MAXSEC, L), i64a(MAXSEC, L), i64a(MAXSEC, L), i64a(MAXSEC, L)
    mark = i64a(MAXSEC)
    cur_sec = np.full(MAXSEC, -1, dtype=np.int64)
    t_prev = i64a(MAXSEC)
    cur_spread, two_sided = i64a(MAXSEC), i64a(MAXSEC)
    acc_msg, acc_ent, acc_trd, acc_vol, acc_bvol, acc_svol, acc_valid, acc_l1 = (i64a(MAXSEC) for _ in range(8))
    acc_tw = f64a(MAXSEC)
    R, RF, nrow = i64a(MAXROWS, NCOL), f64a(MAXROWS, 1), i64a(1)
    s_msg, s_ent, s_trd, s_vol, s_bvol, s_svol = (i64a(MAXSEC) for _ in range(6))
    s_pxmin, s_pxmax, s_pxlast, s_tfirst, s_tlast, s_l1min, s_l1max = (i64a(MAXSEC) for _ in range(7))
    pt, cnt, t_end = i64a(1000, 256), i64a(15), i64a(1)
    dsym, dgrp, dasset = u8a(DEFMAX, 20), u8a(DEFMAX, 6), u8a(DEFMAX, 6)
    dnum, nd = i64a(DEFMAX, 11), i64a(1)
    msgn, last_seq, seq_msg = i64a(1), i64a(MAXSEC), i64a(MAXSEC)      # message counter, RptSeq dedup state

    t0 = time.time()
    total = 0
    buf = bytearray()
    eof = False
    stop = False
    sys.stderr.write("lqscan: %s  linktype=%d  nano_ts=%s  numba=%s  levels=%d\n"
                     % (raw_name, linktype, nano, HAVE_NUMBA, L))
    while not stop:
        if not eof:
            data = fh.read(CHUNK)
            if data:
                buf += data
            else:
                eof = True
        pos, n = 0, len(buf)
        offs, lens = [], []
        while n - pos >= 16:
            if args.max_packets and total + len(offs) >= args.max_packets:
                stop = True
                break
            ts_sec, ts_frac, incl, orig = struct.unpack_from(endian + "IIII", buf, pos)
            if incl > MAXPKT or incl == 0:
                sys.stderr.write("lqscan: corrupt pcap record (incl_len=%d) at offset %d\n" % (incl, pos))
                stop = True
                break
            if n - pos < 16 + incl:
                break
            offs.append(pos + 16)
            lens.append(incl)
            pos += 16 + incl
        if offs:
            arr = np.frombuffer(bytes(memoryview(buf)[:pos]), dtype=np.uint8)
            roff = np.array(offs, dtype=np.int64)
            rlen = np.array(lens, dtype=np.int64)
            scan_chunk(arr, roff, rlen, linktype, port_lo, port_hi,
                       hkey, hval, nsec, bpx, bsz, apx, asz, mark,
                       cur_sec, t_prev, cur_spread, two_sided,
                       acc_msg, acc_ent, acc_trd, acc_vol, acc_bvol, acc_svol, acc_valid, acc_tw, acc_l1,
                       R, RF, nrow,
                       s_msg, s_ent, s_trd, s_vol, s_bvol, s_svol, s_pxmin, s_pxmax, s_pxlast,
                       s_tfirst, s_tlast, s_l1min, s_l1max,
                       pt, cnt, t_end, msgn, last_seq, seq_msg, 1 if args.dedup else 0,
                       keep, keep.shape[0], dsym, dgrp, dasset, dnum, nd)
            total += len(offs)
            del arr
            del buf[:pos]
        if eof and (len(buf) < 16 or n - pos < 16):
            break
        if eof and pos == n:
            break
        if eof and n - pos >= 16:
            # incomplete trailing record
            sys.stderr.write("lqscan: truncated trailing record ignored (%d bytes)\n" % (n - pos))
            break
        if args.progress and total and (total // args.progress) != ((total - len(offs)) // args.progress):
            el = time.time() - t0
            sys.stderr.write("  packets=%d  msgs=%d  rows=%d  %.0fs  (%.0f pkt/s)\n"
                             % (total, cnt[2], nrow[0], el, total / max(el, 1e-9)))
        if args.max_seconds and time.time() - t0 > args.max_seconds:
            sys.stderr.write("lqscan: wall-clock limit reached\n")
            break

    flush_end(cur_sec, t_prev, cur_spread, two_sided, acc_msg, acc_ent, acc_trd, acc_vol,
              acc_bvol, acc_svol, acc_valid, acc_tw, acc_l1, bpx, bsz, apx, asz,
              R, RF, nrow, cnt, hkey, hval, nsec, t_end)
    elapsed = time.time() - t0

    # ---- outputs
    def w(name):
        return open(os.path.join(args.out, "%s.%s" % (tag, name)), "w", newline="", encoding="utf-8")

    def sec1_fields(sec, sid, nmsg, nent, ntrd, vol, bvol, svol, bp, ap, bs, asz, db, da, valid, tw, l1):
        """One TAG.sec1.csv row.  valid is in ns, tw the time-weighted spread in price * seconds."""
        avg = (tw * 1e9 / valid) if valid > 0 else ""
        return [time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(sec))), int(sec),
                int(sid), int(nmsg), int(nent), int(ntrd), int(vol), int(bvol), int(svol),
                bp / 1e9 if bp != 0 else "", ap / 1e9 if ap != 0 else "",   # empty side -> empty field
                int(bs), int(asz), int(db), int(da), int(valid),
                ("%.6g" % tw) if valid > 0 else "", ("%.6g" % avg) if valid > 0 else "", int(l1)]

    def per_instrument(rows_):
        """CSV fields for one instrument's rows in time order; with --fill a row is inserted for every
        quiet second between them (quote carried forward, no activity, and by the "quote is unchanged
        between messages" rule two-sided for the whole second or for none of it)."""
        prev = None
        for r in rows_:
            v = R[r]
            sec = int(v[C_SEC])
            if args.fill and prev is not None and sec > prev[0] + 1:
                psec, pv = prev
                bp, ap = pv[C_B1P], pv[C_A1P]
                valid = NS if (bp > 0 and ap > 0) else 0
                tw = float(ap - bp) * 1e-9 if valid else 0.0
                for s in range(psec + 1, sec):
                    yield sec1_fields(s, v[C_SID], 0, 0, 0, 0, 0, 0, bp, ap, pv[C_B1S], pv[C_A1S],
                                      pv[C_DB], pv[C_DA], valid, tw, 0)
                    nfill[0] += 1
            yield sec1_fields(sec, v[C_SID], v[C_MSG], v[C_ENT], v[C_TRD], v[C_VOL], v[C_BVOL], v[C_SVOL],
                              v[C_B1P], v[C_A1P], v[C_B1S], v[C_A1S], v[C_DB], v[C_DA], v[C_VALID], RF[r, 0], v[C_L1])
            prev = (sec, v)

    nfill = [0]
    with w("sec1.csv") as f:
        wr = csv.writer(f)
        wr.writerow(["time_utc", "sec_epoch", "securityID", "n_msgs", "n_entries", "n_trades", "volume",
                     "buy_volume", "sell_volume", "bid1_px", "ask1_px", "bid1_sz", "ask1_sz",
                     "depth_bid5", "depth_ask5", "valid_ns", "tw_spread", "avg_spread_px", "n_l1_changes"])
        order = np.lexsort((R[:nrow[0], C_SID], R[:nrow[0], C_SEC]))
        groups = {}
        for r in order:
            groups.setdefault(int(R[r, C_SID]), []).append(r)
        # one stream per instrument, merged back into (second, SecurityID) order
        streams = [per_instrument(groups[sid]) for sid in sorted(groups)]
        for row in heapq.merge(*streams, key=lambda row: (row[1], row[2])):
            wr.writerow(row)
    # ---- instrument definitions (template 54): keep the last row per SecurityID.  Done before
    # TAG.secid.csv is written so that the symbols found in this capture label that file too
    # (labels given with --names still win).
    def def_txt(arr, r):
        s = bytes(int(c) for c in arr[r]).split(b"\x00")[0]
        return s.decode("ascii", "replace").strip()
    defs = {}
    for r in range(int(nd[0])):
        v = dnum[r]
        if v[0] <= 0:
            continue
        # MaturityMonthYear: YEAR u16, month u8, day u8 (255 = none), week u8 (255 = none)
        mmy = "%04d-%02d" % (int(v[1]), int(v[2]))
        if v[10] != 255:
            mmy += "-W%d" % int(v[10])
        elif v[3] != 255:
            mmy += "-%02d" % int(v[3])
        defs[int(v[0])] = {
            "securityID": int(v[0]), "symbol": def_txt(dsym, r), "group": def_txt(dgrp, r), "asset": def_txt(dasset, r),
            "maturity": mmy, "tick": (v[4] / 1e9) if v[4] and v[4] != I64NULL else "",
            "display_factor": (v[5] / 1e9) if v[5] and v[5] != I64NULL else "",
            "contract_multiplier": int(v[6]) if v[6] != I32NULL else "",
            "open_interest": int(v[7]) if v[7] != I32NULL else "",
            "cleared_volume": int(v[8]) if v[8] != I32NULL else "", "update_action": int(v[9]),
        }
    for sid, d in defs.items():
        names.setdefault(sid, d["symbol"])
    if defs:
        with w("defs.csv") as f:
            wr = csv.DictWriter(f, fieldnames=["securityID", "symbol", "group", "asset", "maturity", "tick", "display_factor",
                                               "contract_multiplier", "open_interest", "cleared_volume", "update_action"])
            wr.writeheader()
            for sid in sorted(defs):
                wr.writerow(defs[sid])

    with w("secid.csv") as f:
        wr = csv.writer(f)
        wr.writerow(["securityID", "symbol", "n_msgs", "n_entries", "n_trades", "volume", "buy_volume", "sell_volume",
                     "trade_px_min", "trade_px_max", "trade_px_last", "book_px_min", "book_px_max",
                     "first_time_utc", "last_time_utc"])
        rows = []
        for h in range(HS):
            if hkey[h] != -1 and hval[h] >= 0:
                i = hval[h]
                sid = int(hkey[h])
                if sid > 2147483647:
                    sid -= 4294967296
                rows.append((int(s_msg[i]), sid, i))
        rows.sort(reverse=True)
        for _, sid, i in rows:
            wr.writerow([sid, names.get(sid, ""), int(s_msg[i]), int(s_ent[i]), int(s_trd[i]), int(s_vol[i]), int(s_bvol[i]),
                         int(s_svol[i]),
                         s_pxmin[i] / 1e9 if s_pxmin[i] else "", s_pxmax[i] / 1e9 if s_pxmax[i] else "",
                         s_pxlast[i] / 1e9 if s_pxlast[i] else "",
                         s_l1min[i] / 1e9 if s_l1min[i] else "", s_l1max[i] / 1e9 if s_l1max[i] else "",
                         fmt_time(s_tfirst[i]), fmt_time(s_tlast[i])])
    with w("ports.csv") as f:
        wr = csv.writer(f)
        wr.writerow(["dst_port_or_99999_other", "template_id", "n_messages"])
        nz = np.argwhere(pt > 0)
        for (a, b) in nz:
            wr.writerow([int(a) + 14000 if int(a) != 999 else 99999, int(b), int(pt[a, b])])

    tf = s_tfirst[:nsec[0]] if nsec[0] else np.zeros(1, dtype=np.int64)
    tf = tf[tf > 0]
    summ = [
        "input: %s" % raw_name,
        "linktype: %d  nano_timestamps: %s  numba: %s  levels: %d  ports: %s  secids: %s  dedup: %s  fill: %s" % (
            linktype, nano, HAVE_NUMBA, L, args.ports or "all", args.secids or "all",
            "on" if args.dedup else "off", "on" if args.fill else "off"),
        "wall: %.1f s" % elapsed,
        "pcap records: %d" % total,
        "udp packets parsed: %d" % cnt[1],
        "messages seen: %d  (46 book entries: %d, 47 MBO skipped: %d, 48 trade entries: %d)" % (cnt[2], cnt[3], cnt[4], cnt[5]),
        "framing errors: %d   per-second rows: %d   rows dropped (cap %d): %d   rows added by --fill: %d"
        % (cnt[6], nrow[0], MAXROWS, cnt[7], nfill[0]),
        "entries excluded by --secids: %d   entries dropped (SecurityID table cap %d): %d   instrument definitions (54) stored: %d"
        "   definitions dropped (cap %d): %d" % (cnt[8], MAXSEC, cnt[10], cnt[9], DEFMAX, cnt[14]),
        "duplicate entries seen (same RptSeq again: A/B feeds or retransmission): %d   skipped by --dedup: %s"
        "   RptSeq gaps (lost messages or templates not decoded): %d"
        % (cnt[11], cnt[12] if args.dedup else "0 (off)", cnt[13]),
        "distinct SecurityIDs tracked: %d" % nsec[0],
        "event time range (UTC): %s  ->  %s" % (fmt_time(int(tf.min()) if len(tf) else 0), fmt_time(int(t_end[0]))),
    ]
    with w("run.txt") as f:
        f.write("\n".join(summ) + "\n")
    print("\n".join(summ))
    print("\ntop SecurityIDs (securityID symbol msgs entries trades volume trade_px_min..max book_px_min..max):")
    for k, (_, sid, i) in enumerate(rows[:22]):
        print("%10d %-12s %8d %8d %6d %8d  %s..%s  %s..%s" % (
            sid, names.get(sid, "?")[:12], s_msg[i], s_ent[i], s_trd[i], s_vol[i],
            ("%.2f" % (s_pxmin[i] / 1e9)) if s_pxmin[i] > 0 else "-", ("%.2f" % (s_pxmax[i] / 1e9)) if s_pxmax[i] > 0 else "-",
            ("%.2f" % (s_l1min[i] / 1e9)) if s_l1min[i] > 0 else "-", ("%.2f" % (s_l1max[i] / 1e9)) if s_l1max[i] > 0 else "-"))
    nz = pt.sum(axis=1)
    print("\nports -> templates (port: template=count ...), top 8 ports:")
    for a in np.argsort(-nz)[:8]:
        if nz[a] == 0:
            continue
        b = np.argsort(-pt[a])[:8]
        print("  %5d: %s" % (int(a) + 14000 if int(a) != 999 else 99999,
                             "  ".join("%d=%d" % (int(x), int(pt[a, x])) for x in b if pt[a, x] > 0)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
