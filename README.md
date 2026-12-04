# cme-mdp3-lqscan

A small, dependency-light scanner for CME Globex **MDP 3.0** pcap captures (Market Data Platform 3.0).
It decodes template 46 (MDIncrementalRefreshBook / MBPO) and template 48 (trade summary), skips template 47 (MBO)
as fast as possible, keeps a 10-level book per SecurityID and writes **aggregated per-second CSV** only.

    python lqscan.py FILE.pcap.zst --out lqout          # .pcap / .pcap.zst / '-' (stdin)
    zstd -dc FILE.pcap.zst | python lqscan.py -         # if the zstandard module is missing

Outputs: TAG.sec1.csv (per second per SecurityID: message/entry/trade counts, volume, top-of-book quote,
depth, time-weighted spread), TAG.secid.csv (per-SecurityID summary), TAG.ports.csv (UDP port -> template counts),
TAG.run.txt.

Byte layouts follow CME's templates_FixBinary.xml (schema id=1, version 13). Pure Python + NumPy; uses numba
when available (fast path), otherwise falls back to the interpreter (slow, for smoke tests only).
No market data is included or produced beyond the small aggregates. Format reference: CME Group MDP 3.0
(Client Systems Wiki) and the SBE templates published at ftp.cmegroup.com.
