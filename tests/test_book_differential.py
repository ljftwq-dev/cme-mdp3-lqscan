# -*- coding: utf-8 -*-
"""lqscan's level-array book against a deliberately boring reference book.

The reference keeps each side as a plain Python list and uses list.insert() / del; lqscan shifts a
fixed array by hand.  Both see the same random but valid market-by-price update sequences (New only
at a level the book can hold, Change / Delete only at an existing level, prices kept in order), one
message per second, so every TAG.sec1.csv row shows the book right after one message.  The check
covers the book mechanics, the depth sums, the top-of-book change counter and the time weighting.
It compares two implementations of the same understanding of the protocol; it says nothing about
real CME data.  It runs with lqscan's default depth (10) and again with --levels 2, where every slot
of the level array shows up in the output."""
import random

import pytest

from mdp_synth import (NS, T0, I64NULL, BID, CHANGE, DELETE, DELETE_FROM, DELETE_THRU, NEW, OFFER, OVERLAY, RESET,
                       book, capture, entry46, mdp_packet)

TICK = 0.25                       # every price is a multiple of the tick (exact in binary)
TICK_M = 250_000_000              # the tick as a PRICE mantissa
BID_CEILING = 4_000_000_000_000   # bids stay below 4000.0 ...
ASK_FLOOR = 4_000_750_000_000     # ... and asks above 4000.75, so the two sides never cross
INSTRUMENTS = 3
MESSAGES = 150


class RefBook:
    """Best level first; each level is [price mantissa, size].  `levels` is the book depth lqscan keeps."""

    def __init__(self, levels):
        self.levels = levels
        self.sides = [[], []]     # [bids, asks]

    def apply(self, side, level, action, px, sz):
        lv = self.sides[side]
        k = level - 1
        if action == NEW:
            lv.insert(k, [px, sz])
            del lv[self.levels:]
        elif action in (CHANGE, OVERLAY):
            if px != 0 and px != I64NULL:                 # a null price leaves the price as it is
                lv[k][0] = px
            lv[k][1] = sz
        elif action == DELETE:
            del lv[k]
        elif action == DELETE_THRU:
            del lv[:k + 1]
        elif action == DELETE_FROM:
            del lv[k:]

    def top(self):
        return [list(lv[0]) if lv else [0, 0] for lv in self.sides]      # copies: callers compare before / after

    def view(self):
        """What TAG.sec1.csv should show for this book."""
        (bp, bs), (ap, asz) = self.top()
        dk = min(5, self.levels)
        return {"bid1_px": bp, "ask1_px": ap, "bid1_sz": bs, "ask1_sz": asz,
                "depth_bid5": sum(s for _, s in self.sides[0][:dk]), "depth_ask5": sum(s for _, s in self.sides[1][:dk])}


def random_entry(rng, ref):
    """One valid update for `ref`, applied to it: returns (entry46 kwargs, did the top of book change)."""
    side = rng.randrange(2)
    lv = ref.sides[side]
    n = len(lv)
    before = ref.top()
    action = NEW if n == 0 else rng.choices(
        (NEW, CHANGE, OVERLAY, DELETE, DELETE_THRU, DELETE_FROM), (0.35, 0.25, 0.05, 0.2, 0.05, 0.1))[0]
    if action == NEW:
        # a level the book can hold, at a price that keeps the side ordered (bids fall, asks rise)
        room = []
        for k in range(min(n + 1, ref.levels)):
            better = lv[k - 1][0] if k > 0 else (BID_CEILING if side == 0 else 0)
            worse = lv[k][0] if k < n else (0 if side == 0 else ASK_FLOOR + 95_000_000_000_000)
            lo, hi = (worse, better) if side == 0 else (better, worse)
            if hi - lo >= 2 * TICK_M:
                room.append((k, lo, hi))
        if not room:
            return random_entry(rng, ref)
        k, lo, hi = rng.choice(room)
        px = ((lo + hi) // 2) // TICK_M * TICK_M
        level = k + 1
    elif action in (CHANGE, OVERLAY):
        level = rng.randint(1, n)
        px = I64NULL if rng.random() < 0.2 else lv[level - 1][0]          # null price: size only
    else:
        level = rng.randint(1, n)
        px = 0
    sz = rng.randint(1, 100) if action == NEW else (rng.randint(0, 100) if action in (CHANGE, OVERLAY) else 0)
    ref.apply(side, level, action, px, sz)
    return {"px": px / 1e9 if px not in (0, I64NULL) else (I64NULL if px == I64NULL else 0.0), "sz": sz,
            "level": level, "action": action, "etype": BID if side == 0 else OFFER}, ref.top() != before


def random_stream(seed, levels):
    """MESSAGES messages per instrument; message j of instrument i sits in second j*INSTRUMENTS+i.
    Returns the pcap and, per SecurityID, the book view lqscan should print after each message."""
    rng = random.Random(seed)
    books = [RefBook(levels) for _ in range(INSTRUMENTS)]
    packets, expected = [], {}
    for j in range(MESSAGES):
        for i in range(INSTRUMENTS):
            sid, ref, t = 1001 + i, books[i], T0 + (j * INSTRUMENTS + i) * NS
            if rng.random() < 0.02:
                ref.sides = [[], []]                                          # book reset ('J')
                entries, l1 = [{"px": 0.0, "sz": 0, "level": 1, "action": NEW, "etype": RESET}], 0
            else:
                entries, l1 = [], 0
                for _ in range(rng.choice((1, 1, 2, 3))):
                    e, changed = random_entry(rng, ref)
                    entries.append(e)
                    l1 += changed
            packets.append((t, mdp_packet(j * INSTRUMENTS + i + 1, t,
                                          book(t, *[entry46(sid=sid, rptseq=j + 1, **e) for e in entries]))))
            view = ref.view()
            view["n_l1_changes"] = l1
            view["two_sided"] = view["bid1_px"] > 0 and view["ask1_px"] > 0
            view["spread"] = (view["ask1_px"] - view["bid1_px"]) / 1e9
            expected.setdefault(sid, []).append(view)
    return capture(*packets), expected


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("levels", [10, 2])      # 2: every slot of the level array is visible in the output
def test_book_matches_a_reference_book_on_random_updates(run, seed, levels):
    pcap, expected = random_stream(seed, levels)
    result = run(pcap, *(["--levels", str(levels)] if levels != 10 else []))
    assert "levels: %d " % levels in result.run
    for sid, views in expected.items():
        rows = result.rows_for(sid)
        assert len(rows) == len(views)
        for k, (row, v) in enumerate(zip(rows, views)):
            where = "seed %d, SecurityID %d, message %d" % (seed, sid, k)
            for col in ("bid1_px", "ask1_px"):
                assert (float(row[col]) if row[col] else 0.0) == pytest.approx(v[col] / 1e9), (col, where)
            for col in ("bid1_sz", "ask1_sz", "depth_bid5", "depth_ask5", "n_l1_changes"):
                assert int(row[col]) == v[col], (col, where)
            if k < len(views) - 1:
                # the quote after this message holds until the next one, INSTRUMENTS seconds later,
                # so this second is two-sided for all of it or for none of it.  The CSV carries six
                # significant digits, hence the tolerance.
                six_digits = pytest.approx(v["spread"], rel=1e-5)
                if v["two_sided"]:
                    assert (row["valid_ns"], float(row["tw_spread"]), float(row["avg_spread_px"])) == (
                        str(NS), six_digits, six_digits), ("valid_ns/tw_spread", where)
                else:
                    assert (row["valid_ns"], row["tw_spread"], row["avg_spread_px"]) == ("0", "", ""), ("valid_ns/tw_spread", where)
