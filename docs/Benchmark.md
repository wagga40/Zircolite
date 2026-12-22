# Benchmark

Zircolite finished both Windows EVTX scans fastest and used the least CPU time. Its ten
workers and parent process also used the most memory. [RSigma on `main`](#rsigma-on-main)
came second on both and used the least memory.

![Median wall time on one and eleven channels. Zircolite took 2.4 s and 12.7 s. RSigma took 5.0 s and 31.3 s. The tables below give all results.](pics/benchmark.svg)

## Results

All four tools ran in one session on December 22, 2026, on the same logs and the same 10-core
Apple M1 Max. Each used its own rules, so detection counts alone do not show which tool has
better coverage.

Times and memory are medians of three runs after one warm-up. Wall time includes startup, with
the range in parentheses. CPU time and peak resident memory (RSS) cover the parent process and
all workers.

### One channel

**HANCITOR**: 454,806 events in four Sysmon files (478 MiB). Zircolite kept 452,554 after
filtering.

| Tool | Wall time (s) | CPU (s) | Peak RSS (MiB) | Detections | Rules matched |
|---|---:|---:|---:|---:|---:|
| Zircolite | **2.4** (2.39–2.44) | **16.2** | 1,456 | 162,224 | 108 |
| RSigma 0.31.0 (`main`) | 5.0 (4.97–5.01) | 33.2 | **204** | 162,225 | 109 |
| Hayabusa 4.5.2 | 20.3 (19.9–20.4) | 98.0 | 470 | 589,555 | 134 |
| Chainsaw 2.18.1 | 47.4 (47.0–48.0) | 427.9 | 378 | 41,548 | 100 |

### Eleven channels

**T001**: 1,868,682 events in seven forwarded-event logs and one Sysmon file (13.3 GiB).
Zircolite kept 1,720,383 after filtering.

| Tool | Wall time (s) | CPU (s) | Peak RSS (MiB) | Detections | Rules matched |
|---|---:|---:|---:|---:|---:|
| Zircolite | **12.7** (12.67–12.72) | **112.5** | 2,799 | 264,202 | 125 |
| RSigma 0.31.0 (`main`) | 31.3 (31.3–31.9) | 243.4 | **297** | 264,254 | 127 |
| Hayabusa 4.5.2 | 101.1 (100.9–104.0) | 639.6 | 836 | 703,922 | 183 |
| Chainsaw 2.18.1 | 178.1 (176.6–178.6) | 1,622.6 | 1,174 | 122,997 | 83 |

Hayabusa's default channel filter can miss events in mixed-channel files. With `-A`, one run
took 109.2 s and found 711,190 detections from 212 rules.

## RSigma on main

The binary reported version 0.31.0 and was built from
[`main` at `2359437`](https://github.com/timescale/rsigma/commit/2359437d2c6251d92ca72ef2f502f3460f4ea586).
One `engine eval` call per dataset read all its EVTX files with parallel decoding. Timing
covers rule loading, evaluation and NDJSON output without full event payloads. RSigma processed
every record.

It loaded 4,290 rules: 2,864 Windows rules, of which the 1,426 process creation rules have a
Sysmon event 1 version and a second one for Security event 4688. Both versions count as one
matched rule. The [benchmark tool guide](https://github.com/wagga40/Zircolite/tree/master/tools#tool-benchmarkpy)
gives the commands.

## Changes since 4.11.0

The same day, release 4.11.0 ran against the 4.12.0 engine (commit `bac0e63`), the version in
the tables above, each with the libraries its own lock file pins. Both used the same 4,527 rules
and found identical detections, row IDs and match order included.

| Input | Wall time (s) | Time saved | CPU time (s) | CPU saved | Peak RSS (MiB) |
|---|---:|---:|---:|---:|---:|
| HANCITOR | 2.87 → 2.34 | 18.6% | 20.7 → 16.1 | 22.1% | 1,603 → 1,448 |
| T001 | 16.00 → 12.77 | 20.2% | 140.7 → 111.8 | 20.5% | 2,563 → 2,766 |
| SOC, 450 files | 18.50 → 12.72 | 31.3% | 165.6 → 115.5 | 30.2% | 1,685 → 1,587 |

The versions alternated after one warm-up: nine runs each on HANCITOR, five on the others. T001
is the exception on memory, with a peak 7.9% higher.

Most of the gain comes from [running the rules](Internals.md#rule-execution): the
[compiled kernel](Internals.md#processing-modes) now searches for their literals, rules without a
candidate event are settled together, and [regexes](Internals.md#the-regexp-function) are searched
in cheaper forms. Small files gain most, since rules take most of their time.

## Packages and the viewer

Medians of three runs of `bac0e63` after one warm-up. Each run also wrote its detections as JSON.

| Output | HANCITOR | T001 |
|---|---:|---:|
| JSON detections alone | 2.4 s | 12.6 s |
| With a CSV timeline of the detections | 3.6 s, 126 MB | 14.2 s, 825 MB |
| With a CSV timeline of every event (default) | 4.3 s, 418 MB | 27.5 s, 6.24 GB |
| With a [viewer package](Viewer.md) | 4.5 s, 34 MB | 35.3 s, 192 MB |

In November, both packages opened in Chromium in 1.9 s. On T001, `--package-explore-index` made
paging 3.5 times faster and host, channel or EventID lookups up to twice as fast, for a zip 4.6%
larger.

## Setup and method

The Mac had 64 GB of RAM and an internal SSD. Zircolite used Python 3.14.11, SQLite 3.55.0,
`evtx` 0.18.0, msgspec 0.23.0 and the compiled flattening kernel. Each run waited until the
machine had used less than one core for three seconds. Memory was sampled every 20 ms.

| Tool | Rules loaded | Rule source |
|---|---:|---|
| Zircolite | 4,527 | `rules_windows_merged.json` from [SigmaHQ `f76bd01`](https://github.com/SigmaHQ/sigma/commit/f76bd016a2a63de3c87ac88324b4a875ae137435) |
| [RSigma](#rsigma-on-main) | 4,290 | SigmaHQ `f76bd01` |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | 4,703 | hayabusa-rules `dc3b911` |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | 3,641 | Built-in rules and mapped SigmaHQ `f76bd01` rules |

Run each command once per input directory:

```shell
# Time Zircolite three times
pdm run python tools/tool-benchmark.py --events /path/to/corpus --runs 3 --warmup 1 --idle-cores 1

# Compare this checkout with a checkout of 4.11.0 that has its own environment
pdm run python tools/throughput-benchmark.py --events /path/to/corpus \
  --ruleset rules/rules_windows_merged.json --modes auto --variants baseline current \
  --baseline-root /path/to/4.11.0 --baseline-python /path/to/4.11.0/.venv/bin/python \
  --warmup 1 --passes 5 --strict-parity
```
