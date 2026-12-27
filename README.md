# cme-mdp3-lqscan

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A single-file scanner for CME Globex **MDP 3.0** pcap captures (Market Data Platform 3.0, SBE
encoding). It keeps a price-level book per instrument and writes small **per-second liquidity
aggregates** as CSV, so that a capture of licensed market data never has to leave the machine it
was recorded on: only the aggregates come out.

- Decodes template 46 (`MDIncrementalRefreshBook`, market-by-price), 48 (trade summary) and 54
  (instrument definitions); template 47 (MBO) and everything else is skipped after being counted.
- Pure Python + NumPy. It uses [numba](https://numba.pydata.org/) for the hot loop when numba is
  importable and falls back to the interpreter otherwise (the fallback is for smoke tests; it is
  far slower than the numba path).
- One file, `lqscan.py`, with no packaging. Nothing to install beyond NumPy (numba and, for
  `.zst` input, `zstandard` are optional).
- **No market data is in this repository.** The tests build synthetic packets themselves.

## Usage

```
python lqscan.py FILE.pcap.zst --out lqout          # .pcap / .pcap.zst / .pcap.gz / '-' (stdin)
zstd -dc FILE.pcap.zst | python lqscan.py -         # if the zstandard module is missing
```

`FILE` is a classic pcap (not pcapng: convert with `editcap -F pcap in.pcapng out.pcap`).
Accepted link layers: Ethernet with and without 802.1Q / 802.1ad VLAN tags, raw IPv4, Linux
SLL and SLL2. All four byte-order / timestamp variants of the pcap header are accepted.

| option | meaning |
| --- | --- |
| `--out DIR` | output directory (default `./lqout`) |
| `--tag NAME` | prefix of the output files (default: the input file name without extension) |
| `--ports LO,HI` | keep only UDP destination ports in the inclusive range `LO..HI` (default: all) |
| `--dedup` | skip entries whose RptSeq was already applied (see "Duplicates") |
| `--fill` | also write a row for every second without messages between an instrument's first and last row (see "How the rows are built") |
| `--levels N` | book depth to maintain, 1..50 (default 10) |
| `--secids ID,...` | track only these SecurityIDs; entries for others are counted but not applied |
| `--names FILE` | CSV with columns `securityID,symbol` (e.g. an earlier `TAG.defs.csv`) used to label `TAG.secid.csv` |
| `--max-packets N` | stop after N pcap records (smoke test) |
| `--max-seconds S` | stop after S wall-clock seconds |
| `--progress N` | print a progress line every N packets (0 = off) |

Pass `--ports` whenever the capture holds more than the channels you want. Each CME channel is
sent on its own UDP ports. The A and the B feed of a channel are neighbouring ports (`14310` and
`14311` in the public sample below), so a range that covers both takes every message of that
channel twice; the MBO channel of an instrument also repeats the trade summary that its MBP
channel carries.

## Output files

All prices are written as transmitted: the SBE `PRICE` mantissa divided by 1e9. The instrument's
`display_factor` (see `TAG.defs.csv`) is **not** applied; for most futures it is 1.

### `TAG.sec1.csv` -- one row per (second, SecurityID)

A row exists only for a second in which the instrument received at least one 46/48 message.
Seconds without messages have no row, so the table is sparse -- unless `--fill` is given (see
"How the rows are built").

| column | meaning | unit |
| --- | --- | --- |
| `time_utc` | start of the second as `YYYY-MM-DD HH:MM:SS` | UTC |
| `sec_epoch` | the same second as Unix time | seconds |
| `securityID` | CME instrument identifier | |
| `n_msgs` | 46/48 messages with at least one entry for this instrument | count |
| `n_entries` | template-46 entries for this instrument (bids, offers, implied, reset) | count |
| `n_trades` | template-48 entries with `MDUpdateAction = New` (adjustments and busts are not trades) | count |
| `volume` | summed `TradeSize` of those trades | contracts |
| `buy_volume`, `sell_volume` | part of `volume` with aggressor side buy (1) / sell (2) | contracts |
| `bid1_px`, `ask1_px` | best bid / offer **at the end of the second**; empty field when that side is empty | price |
| `bid1_sz`, `ask1_sz` | size at level 1 at the end of the second (0 when the side is empty) | contracts |
| `depth_bid5`, `depth_ask5` | sum of the sizes on the best 5 levels (fewer if `--levels` is below 5) | contracts |
| `valid_ns` | time inside the second during which both sides of the book were non-empty | ns |
| `tw_spread` | time-weighted spread: sum over the two-sided time of (`ask1_px` - `bid1_px`) x duration | price x seconds |
| `avg_spread_px` | `tw_spread / valid_ns`, in price; empty when `valid_ns` is 0 | price |
| `n_l1_changes` | bid/offer entries that changed the price **or size** of the best bid or offer | count |

Rows are sorted by `sec_epoch`, then `securityID`. Before this rewrite `tw_spread` was
1e9 times too large (see `CHANGELOG.md`); `avg_spread_px` is unchanged.

### `TAG.secid.csv` -- one row per SecurityID

Whole-capture totals per instrument, sorted by `n_msgs` (descending): `securityID`,
`symbol` (from `--names`, else from the template-54 definitions of this capture, else empty),
`n_msgs`, `n_entries`, `n_trades`, `volume`, `buy_volume`, `sell_volume`,
`trade_px_min` / `trade_px_max` / `trade_px_last` (prices of New trades), `book_px_min` /
`book_px_max` (lowest / highest positive price of any bid/offer entry), `first_time_utc` /
`last_time_utc` (TransactTime of the first / last message for the instrument, with nanoseconds).
The trade and book price ranges are what you use to tell which contract a SecurityID is when no
instrument definition is in the capture.

### `TAG.ports.csv` -- traffic census

`dst_port_or_99999_other`, `template_id`, `n_messages`: how many SBE messages of each template
were seen on each UDP destination port from 14000 to 14998 (one line per port and template);
every other port is added up under 99999. Use it to pick the `--ports` range and to see how
much MBO (47) traffic a capture holds.

### `TAG.defs.csv` -- instrument definitions (template 54)

Written only if the capture contains `MDInstrumentDefinitionFuture54` messages (block length 224
since schema version 10, 216 before): the last one per `securityID` with `symbol`, `group`,
`asset`, `maturity` (`YYYY-MM`; `-W1`..`-W5` appended for weekly and `-DD` for dated contracts),
`tick` (MinPriceIncrement), `display_factor`, `contract_multiplier`, `open_interest`,
`cleared_volume` and `update_action`. Null values are empty fields.

### `TAG.run.txt` -- run summary

The same text that is printed: input and settings, wall time, pcap records, UDP packets parsed,
messages seen (46 entries / 47 skipped / 48 trade entries), framing errors, rows written and
rows dropped, rows added by `--fill`, entries excluded by `--secids`, entries dropped because the
8000-instrument table was full, instrument definitions stored and dropped, duplicate entries seen
and skipped, RptSeq gaps, distinct SecurityIDs, event time range, the top 22 instruments and the
port -> template census.

## How the rows are built

- Time is CME `TransactTime` (matching-engine time, nanoseconds since the Unix epoch). Every
  interval before a message is attributed to the quote state that existed before that message.
- When an instrument's first message arrives the clock starts at that message; the book is
  empty until the entries say otherwise.
- A message for instrument X in a new second closes X's row for the previous second at that
  second's boundary. Seconds in between, in which X had no messages, get no row: the tool
  assumes the quote was unchanged, but it does not invent rows for it.
- The last row of an instrument ends at the end of its second or at the last packet of the
  capture (`SendingTime`), whichever comes first.
- `valid_ns` and the spread columns only count time during which both best bid and best offer
  exist. Negative prices are stored, but never count as a valid quote.
- With `--fill` the quiet seconds between an instrument's first and last row get a row each:
  all counts 0, the quote and depth of the preceding row carried forward, and `valid_ns` /
  `tw_spread` for a full second if that quote was two-sided, else 0 and empty. Nothing is
  filled before an instrument's first row or after its last one, and the (second, SecurityID)
  order of the table is kept. The run summary reports how many rows `--fill` added.

## Duplicates, gaps, `--dedup`

Every message for an instrument carries the instrument's next `RptSeq`, and all entries of that
message share it. When the A and the B feed of a channel end up in one capture, or the capture
contains retransmissions, the same message appears more than once. By default lqscan applies it
every time (the output is unchanged from earlier versions) and only counts the repeats.

With `--dedup`, an entry is skipped when its RptSeq is not above the last one applied for that
instrument -- except a `'J'` book-reset entry, which always passes and starts the sequence over.
Entries of the *same* message are never mistaken for repeats. A skipped message does not touch
the book, the counters or the clock.

`RptSeq gaps` in the run summary counts jumps in an instrument's RptSeq between the 46/48
messages lqscan decodes. A jump means either lost packets or a message of a template lqscan
does not read (statistics 37/49/50/51 also advance RptSeq); the two cannot be told apart here.
`0` means the capture is complete for every instrument.

## Limitations

- **No recovery.** lqscan reads an incremental feed; it does not apply market-recovery snapshots
  (template 52). After a real gap the affected books can be wrong.
- **Late join.** A capture that does not start with the start-of-day book reset yields
  incomplete books for instruments that were already trading: levels that exist but are not
  touched during the capture never appear. Treat the beginning of such a capture as warm-up.
- Only explicit bid/offer entries update the book. Implied entries (`E`/`F`), statistics and
  status templates are ignored; `'J'` (book reset) empties the book.
- One run keeps at most 8000 instruments, 8000 instrument definitions and 1,200,000 per-second
  rows; beyond that, entries, definitions respectively rows are dropped and counted in
  `TAG.run.txt`.

## What is verified, and what is not

- The byte layouts of templates 46, 48 and 54 follow CME's schema; the template-54 offsets and
  the template-46 entry stride were cross-checked against real v9 messages that
  [roq-trading/roq-cme](https://github.com/roq-trading/roq-cme) keeps in its public tests.
- The level-array book is checked against a deliberately simple reference book on random but
  valid update sequences (`tests/test_book_differential.py`, at depth 10 and at depth 2 where
  every slot of the array is visible in the output).
- The test suite decodes synthetic packets only. The public sample below contains nothing but
  heartbeats. So the book and trade logic has **not** been checked against a live capture inside
  this repository; do that once on your own data before trusting the numbers.
- Not verified: whether a weekly RptSeq restart always comes with a `'J'` entry (if it does
  not, `--dedup` would drop messages until the sequence passes its old maximum); the offsets of
  the statistics templates that also advance RptSeq; that the trade summary really travels on
  both the MBO and the MBP channel of an instrument (the reason for the `--ports` advice);
  DeleteThru / DeleteFrom / Overlay on real data.
- The throughput below is measured on a synthetic capture, not on a trading day. On small files
  the wall time is dominated by numba compiling the kernel once (3.4 s with numba against 0.0 s
  for the fallback on the 760-packet sample).

## Throughput

`bench/bench_synth.py` builds a synthetic capture, runs the scanner on both execution paths and
prints what it measured:

```
python bench/bench_synth.py                      # 1,000,000 messages, 50 instruments; --json FILE saves the numbers
```

One run of it (Windows 11, Python 3.14.5, NumPy 2.4.5, numba 0.66.0, one process):

| path | messages (pcap size) | scan only | messages / s | first run |
| --- | ---: | ---: | ---: | ---: |
| numba | 1,000,000 (84.7 MB) | 0.88 s, median of 0.88 / 0.88 / 0.85 | 1.1 million | 4.28 s, almost all of it JIT compilation |
| pure Python (`LQSCAN_NO_NUMBA=1`) | 200,000 (16.9 MB) | 3.69 s, median of 3.64 / 3.69 / 4.29 | 54,000 | 3.93 s |

"Scan only" is the wall time of `lqscan.main()` -- reading the pcap records through writing the
CSV files -- after one untimed warm-up run, so the JIT compilation is not in it. What these
numbers do not show: the order flow is random, so the mix of a real capture is different (busier
instruments, more one-entry bursts, more instruments); nothing is compressed, while a real
capture is usually a `.pcap.zst` whose decompression adds to the time; the file is in the page
cache; and it is one machine. Compare the two paths and runs on one machine; do not read the
absolute value as a promise for a real file.

## Trying it on a public sample

Databento publishes a small free sample of a Globex capture; it is the sample that
[parthokunda/MDP-Order-Book-Generator](https://github.com/parthokunda/MDP-Order-Book-Generator)
points at:

```
curl -O https://sample-pcaps-dl.databento.com/glbx-all/20230716/dc3-glbx-a-20230716T133000.pcap.zst
python lqscan.py dc3-glbx-a-20230716T133000.pcap.zst --out lqout
```

It is ten minutes of a Sunday (2023-07-16, from 13:30 UTC) with the market closed: heartbeats
only (template 12), so it checks the pcap / UDP / SBE framing but not the book logic. Output of
the run:

```
lqscan: sample.pcap.zst  linktype=1  nano_ts=True  numba=True  levels=10
input: sample.pcap.zst
linktype: 1  nano_timestamps: True  numba: True  levels: 10  ports: all  secids: all  dedup: off  fill: off
wall: 3.4 s
pcap records: 760
udp packets parsed: 760
messages seen: 760  (46 book entries: 0, 47 MBO skipped: 0, 48 trade entries: 0)
framing errors: 0   per-second rows: 0   rows dropped (cap 1200000): 0   rows added by --fill: 0
entries excluded by --secids: 0   entries dropped (SecurityID table cap 8000): 0   instrument definitions (54) stored: 0   definitions dropped (cap 8000): 0
duplicate entries seen (same RptSeq again: A/B feeds or retransmission): 0   skipped by --dedup: 0 (off)   RptSeq gaps (lost messages or templates not decoded): 0
distinct SecurityIDs tracked: 0
event time range (UTC): -  ->  2023-07-16 13:39:52.354422685

top SecurityIDs (securityID symbol msgs entries trades volume trade_px_min..max book_px_min..max):

ports -> templates (port: template=count ...), top 8 ports:
  14460: 12=20
  14461: 12=20
  14440: 12=20
  14441: 12=20
  14430: 12=20
  14431: 12=20
  14384: 12=20
  14385: 12=20
```

(The file was renamed to `sample.pcap.zst` for this transcript; `lqout/sample.ports.csv` lists
38 ports with 20 heartbeats each, 18 A/B pairs such as `14310`/`14311` among them.)

## Format reference

Byte layouts follow CME's `templates_FixBinary.xml` (schema id 1, version 13), published on
CME's FTP site (`ftp.cmegroup.com/SBEFix/Production/Templates/`), and the CME Group MDP 3.0
Client Systems Wiki: *SBE Technical Headers*, *Packet Structure with Event Based Messaging*,
*Incremental Refresh SBE Template Book Processing*, *Incremental Feed Arbitration*,
*Market Data Incremental Refresh - Trade Summary*, *Market Data Security Definition - Futures*.
The packet header is `SequenceNumber uInt32` + `SendingTime uInt64`; each message starts with
`MsgSize u16, BlockLength u16, TemplateId u16, SchemaId u16, Version u16`.

## Verifying

```
pip install numpy numba pytest ruff
pytest -q                      # every test runs on the numba path and on the pure-Python fallback
ruff check lqscan.py tests bench
python bench/bench_synth.py    # throughput on a synthetic capture, see "Throughput"
LQSCAN_NO_NUMBA=1 pytest -q    # also works with the fallback forced everywhere (POSIX shell syntax)
```

`tests/mdp_synth.py` builds synthetic MDP 3.0 packets (made-up prices, sizes and SecurityIDs)
in a temporary directory; `tests/test_lqscan.py` runs `lqscan.main()` on them and checks the
CSV output; `tests/test_book_differential.py` feeds random valid update sequences to lqscan and
to a plain-list reference book and compares what comes out. Nothing real is decoded, so the
suite proves the decoding logic and the output format, not the behaviour on a live capture.

## License

MIT, see `LICENSE`.
