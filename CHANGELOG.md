# Changelog

All notable changes to this project are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- **`tw_spread` in `TAG.sec1.csv` was 1e9 times too large.** It is now the time-weighted
  spread in *price x seconds*, the same price unit as `avg_spread_px`.
  Conversion: `old_value / 1e9 = new_value`. `avg_spread_px` does not change (it was
  computed correctly before because two scale factors cancelled).
- The last row of every SecurityID no longer stretches to the end of the capture. Its
  `valid_ns` / `tw_spread` stop at the end of that UTC second, or at the last packet seen
  in the capture, whichever comes first. (Example: an instrument whose last message was at
  10 s in a capture ending at 3700 s used to get `valid_ns = 3690000000000`; it now gets at
  most `1000000000`.)
- An empty bid or ask side is written as an empty field in `bid1_px` / `ask1_px` instead
  of `0.0`.
- Entries whose SecurityID does not fit in the 8000-instrument table are still dropped,
  but no longer silently: the run summary reports
  `entries dropped (SecurityID table cap 8000): N`.
- `bytes.from_hex` (a typo for `fromhex`) made every input whose magic number is not one
  of the first three pcap variants raise `AttributeError` instead of being handled. Nanosecond
  pcap files written big-endian are decoded again, and pcapng / non-pcap inputs exit with
  code 2 and the intended message.
- `--ports` help text now describes what the option does: an inclusive `LO,HI` range.

### Added
- Test suite on synthetic MDP 3.0 captures (`tests/`). Each test runs on both the numba
  fast path and the pure-Python fallback (`LQSCAN_NO_NUMBA=1`) within one `pytest` run.
- `pyproject.toml` holding only tool configuration (pytest, ruff); `lqscan.py` is still a
  single-file script with nothing to install.
- GitHub Actions workflow (`.github/workflows/ci.yml`): lint + tests on ubuntu, tests on
  windows.
- `LICENSE` (MIT) and `.gitignore` (which also keeps captures out of the repository).

### Changed
- README rewritten: what every output column means and in which unit, how the per-second
  rows are built, the sparse-row convention, the limitations, and how to verify.
