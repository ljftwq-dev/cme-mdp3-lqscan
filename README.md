# cme-mdp3-lqscan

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
| `--levels N` | book depth to maintain, 1..50 (default 10) |
| `--secids ID,...` | track only these SecurityIDs; entries for others are counted but not applied |
| `--names FILE` | CSV with columns `securityID,symbol` (e.g. an earlier `TAG.defs.csv`) used to label `TAG.secid.csv` |
| `--max-packets N` | stop after N pcap records (smoke test) |
| `--max-seconds S` | stop after S wall-clock seconds |
| `--progress N` | print a progress line every N packets (0 = off) |

Pass `--ports` whenever the capture holds more than the channels you want. Each CME channel is
sent on its own UDP ports, and the MBO channel of an instrument repeats the trade summary that
its MBP channel also carries; without a port filter such trades are counted twice.

## Output files

All prices are written as transmitted: the SBE `PRICE` mantissa divided by 1e9. The instrument's
`display_factor` (see `TAG.defs.csv`) is **not** applied; for most futures it is 1.

### `TAG.sec1.csv` -- one row per (second, SecurityID)

A row exists only for a second in which the instrument received at least one 46/48 message.
Seconds without messages have no row, so the table is sparse (see "How the rows are built").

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
`symbol` (from `--names` or from template 54, else empty), `n_msgs`, `n_entries`, `n_trades`,
`volume`, `buy_volume`, `sell_volume`, `trade_px_min` / `trade_px_max` / `trade_px_last`
(prices of New trades), `book_px_min` / `book_px_max` (lowest / highest positive price of any
bid/offer entry), `first_time_utc` / `last_time_utc` (TransactTime of the first / last message
for the instrument, with nanoseconds). The trade and book price ranges are what you use to tell
which contract a SecurityID is when no instrument definition is in the capture.

### `TAG.ports.csv` -- traffic census

`dst_port_or_99999_other`, `template_id`, `n_messages`: how many SBE messages of each template
were seen on each UDP destination port from 14000 to 14998 (one line per port and template);
every other port is added up under 99999. Use it to pick the `--ports` range and to see how
much MBO (47) traffic a capture holds.

### `TAG.defs.csv` -- instrument definitions (template 54)

Written only if the capture contains `MDInstrumentDefinitionFuture54` messages: the last one per
`securityID` with `symbol`, `group`, `asset`, `maturity` (`YYYY-MM`, or `YYYY-MM-Wnn` for weekly
contracts), `tick` (MinPriceIncrement), `display_factor`, `contract_multiplier`, `open_interest`,
`cleared_volume` (empty when null) and `update_action`.

### `TAG.run.txt` -- run summary

The same text that is printed: input and settings, wall time, pcap records, UDP packets parsed,
messages seen (46 entries / 47 skipped / 48 trade entries), framing errors, rows written and
rows dropped, entries excluded by `--secids`, entries dropped because the 8000-instrument table
was full, instrument definitions stored, distinct SecurityIDs, event time range, the top 22
instruments and the port -> template census.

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

## Limitations

- **No recovery.** lqscan reads an incremental feed; it does not apply market-recovery snapshots
  (template 52) and does not detect packet loss. After a gap the affected books can be wrong.
- **Late join.** A capture that does not start with the start-of-day book reset yields
  incomplete books for instruments that were already trading: levels that exist but are not
  touched during the capture never appear. Treat the beginning of such a capture as warm-up.
- **Duplicates.** If both the A and the B feed of a channel are captured, or the capture
  contains retransmissions, every message is applied twice.
- Only explicit bid/offer entries update the book. Implied entries (`E`/`F`), statistics and
  status templates are ignored; `'J'` (book reset) empties the book.
- One run keeps at most 8000 instruments and 1,200,000 per-second rows; beyond that, entries
  respectively rows are dropped and counted in `TAG.run.txt`.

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
ruff check lqscan.py tests
LQSCAN_NO_NUMBA=1 pytest -q    # also works with the fallback forced everywhere (POSIX shell syntax)
```

`tests/mdp_synth.py` builds synthetic MDP 3.0 packets (made-up prices, sizes and SecurityIDs)
in a temporary directory; `tests/test_lqscan.py` runs `lqscan.main()` on them and checks the
CSV output. Nothing real is decoded, so the suite proves the decoding logic and the output
format, not the behaviour on a live capture.

## License

MIT, see `LICENSE`.
