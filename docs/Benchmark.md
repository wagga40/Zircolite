# Benchmark

Zircolite finished both Windows EVTX scans fastest and used the least CPU time.
Its ten workers and parent process used the most memory. [RSigma on `main`](#rsigma-on-main)
finished second on both scans and used the least memory, 204 MiB on one
channel and 297 MiB on eleven.

![Median wall time on one and eleven channels. Zircolite took 2.4 s and 12.7 s. RSigma took 5.0 s and 31.3 s. The tables below give all results.](pics/benchmark.svg)

## Results

All four tools ran in one session on December 22, 2026, on the same logs and
10-core Apple M1 Max. Zircolite ran from `master` at `bac0e63`, which is
[faster than release 4.11.0](#changes-since-4110). Each tool used its own rules, so
detection counts alone cannot tell you which tool has better coverage.

Times and peak memory are medians of three runs after one warm-up. Each run
began after three seconds with less than one core busy. Wall time includes
startup, with the range in parentheses. CPU time and peak resident memory
(RSS) include the parent process and all workers.

### One channel

**HANCITOR** has 454,806 events in four Sysmon files (478 MiB).
Zircolite kept 452,554 after filtering.

| Tool | Wall time (s) | CPU (s) | Peak RSS (MiB) | Detections | Rules matched |
|---|---:|---:|---:|---:|---:|
| Zircolite | **2.4** (2.39–2.44) | **16.2** | 1,456 | 162,224 | 108 |
| RSigma 0.31.0 (`main`) | 5.0 (4.97–5.01) | 33.2 | **204** | 162,225 | 109 |
| Hayabusa 4.5.2 | 20.3 (19.9–20.4) | 98.0 | 470 | 589,555 | 134 |
| Chainsaw 2.18.1 | 47.4 (47.0–48.0) | 427.9 | 378 | 41,548 | 100 |

### Eleven channels

**T001** has 1,868,682 events in seven forwarded-event logs and one Sysmon
file (13.3 GiB). Zircolite kept 1,720,383 after filtering.

| Tool | Wall time (s) | CPU (s) | Peak RSS (MiB) | Detections | Rules matched |
|---|---:|---:|---:|---:|---:|
| Zircolite | **12.7** (12.67–12.72) | **112.5** | 2,799 | 264,202 | 125 |
| RSigma 0.31.0 (`main`) | 31.3 (31.3–31.9) | 243.4 | **297** | 264,254 | 127 |
| Hayabusa 4.5.2 | 101.1 (100.9–104.0) | 639.6 | 836 | 703,922 | 183 |
| Chainsaw 2.18.1 | 178.1 (176.6–178.6) | 1,622.6 | 1,174 | 122,997 | 83 |

Hayabusa's default channel filter can miss events in mixed-channel files.
With `-A`, one run took 109.2 s and found 711,190 detections from 212 rules.

## RSigma on main

The RSigma binary reported version 0.31.0. The benchmark used
[`main` at `2359437`](https://github.com/timescale/rsigma/commit/2359437d2c6251d92ca72ef2f502f3460f4ea586)
and [SigmaHQ rules at `f76bd01`](https://github.com/SigmaHQ/sigma/commit/f76bd016a2a63de3c87ac88324b4a875ae137435).
One `engine eval` invocation per dataset processed all its EVTX files with
parallel decoding. Timing included rule loading, evaluation and NDJSON
output without full event payloads.

Before timing, the script selected 2,864 Windows detection rules and built
the field mappings. For 1,426 process creation rules, it kept the Sysmon
event 1 version and added a variant for Security event 4688. This brought
the total to 4,290 loaded rules. Both variants share a Sigma ID and count
as one matched rule.

<details>
<summary>All six timed RSigma runs</summary>

| Dataset | Run | Wall time (s) | CPU (s) | Peak RSS (MiB) |
|---|---:|---:|---:|---:|
| HANCITOR | 1 | 4.97 | 32.9 | 205.4 |
| HANCITOR | 2 | 4.98 | 33.2 | 203.7 |
| HANCITOR | 3 | 5.01 | 33.6 | 203.6 |
| T001 | 1 | 31.92 | 246.7 | 294.7 |
| T001 | 2 | 31.31 | 242.2 | 296.6 |
| T001 | 3 | 31.32 | 243.4 | 298.3 |

RSigma processed every record in both datasets. Detection and matched-rule
counts stayed the same across all passes for each dataset. The summary
tables and chart use medians calculated before rounding.

</details>

### Reproduce the RSigma runs

Use local checkouts of the revisions above at `/opt/rsigma` and `/opt/sigma`.
From the Zircolite checkout, build RSigma once with Cargo's release profile.
Run the second command once per dataset, replacing `/path/to/corpus` with
its directory. `--only rsigma` skips the other tools and their version checks.

```sh
(cd /opt/rsigma && cargo build --locked --release -p rsigma --all-features)

pdm run python tools/tool-benchmark.py --events /path/to/corpus --only rsigma \
  --rsigma /opt/rsigma/target/release/rsigma --rsigma-sigma /opt/sigma/rules \
  --rsigma-sigma /opt/sigma/rules-emerging-threats \
  --rsigma-sigma /opt/sigma/rules-threat-hunting --runs 3 --warmup 1 --idle-cores 1
```

The script prints the summary and the path to the JSON report. Use
`--report` to choose a different file for each dataset. See the
[benchmark tool guide](https://github.com/wagga40/Zircolite/tree/master/tools#tool-benchmarkpy)
for the complete comparison command.

## Changes since 4.11.0

The same day, release 4.11.0 was compared with `bac0e63`, each with the libraries its own
lock file pins and both with the same 4,527 rules. Detections were identical, including row
IDs and match order.

| Input | Wall time (s) | Time saved | CPU time (s) | CPU saved | Peak RSS (MiB) | Detections |
|---|---:|---:|---:|---:|---:|---:|
| HANCITOR | 2.87 → 2.34 | 18.6% | 20.7 → 16.1 | 22.1% | 1,603 → 1,448 | 162,224 |
| T001 | 16.00 → 12.77 | 20.2% | 140.7 → 111.8 | 20.5% | 2,563 → 2,766 | 264,202 |
| SOC, 450 files | 18.50 → 12.72 | 31.3% | 165.6 → 115.5 | 30.2% | 1,685 → 1,587 | 288,297 |

Arrows show the medians. The two versions alternated after one warm-up, nine runs each on
HANCITOR and five on the others, with ten workers and JSON output. One 16 MB file on its own
went from 0.84 to 0.59 s. T001 is the exception on memory: its peak rose by 7.9%.

The SOC files gain most because they are small, so running the rules takes most of the time:

- the [compiled kernel](Internals.md#processing-modes) has C types, and now also decides the
  event filter, scans the prefilter's fields and searches for the rules' literals. That
  search alone is 3.3 to 6.3 times faster than the Aho–Corasick automaton it replaces, on
  values from the three inputs;
- rules without a candidate event are mostly [settled together](Internals.md#rule-execution)
  and never reach SQLite;
- regexes are searched in [cheaper forms](Internals.md#the-regexp-function), and short values
  without a clock;
- a file's first columns are declared in one statement, and the prefilter's compile checks
  come from the analysis cache.

msgspec also replaced orjson, which costs 1 to 1.5% of CPU time. The figures include it.

## Packages and the viewer

Medians of three runs of `bac0e63` on December 22, after one warm-up. Each run also
wrote its detections as JSON.

| Output | HANCITOR | T001 |
|---|---:|---:|
| JSON detections alone | 2.4 s | 12.6 s |
| With a CSV timeline of the detections | 3.6 s, 126 MB | 14.2 s, 825 MB |
| With a CSV timeline of every event (default) | 4.3 s, 418 MB | 27.5 s, 6.24 GB |
| With a [viewer package](Viewer.md) | 4.5 s, 34 MB | 35.3 s, 192 MB |

In November, packages of both inputs opened in Chromium in 1.9 s. On T001,
`--package-explore-index` made paging 3.5 times faster and host, channel or EventID lookups
up to twice as fast. The ZIP grew by 4.6%.

## EVTX prefilter and worker memory

These changes shipped in 4.11.0. In a separate test before that release, they cut peak
memory by **7.3–16.2%**. Both versions returned the same detections, including duplicate
matches, row IDs, rule metadata and match order within each result.

| Input | Wall time (s) | Time saved | Peak RSS (MiB) | Memory saved | Detections |
|---|---:|---:|---:|---:|---:|
| HANCITOR | 3.23 → 2.92 | 9.6% | 1,786 → 1,603 | 10.2% | 162,224 |
| T001 | 18.03 → 17.43 | 3.3% | 2,756 → 2,555 | 7.3% | 264,200 |
| SOC, 450 files | 22.18 → 20.00 | 9.8% | 1,999 → 1,675 | 16.2% | 288,297 |

Arrows show the median for `003f611` followed by the median for `790b095`.
The two versions alternated for five runs each, using ten workers, 4,529 rules
and JSON output. Percentages use unrounded medians.

T001 timings overlapped, so the memory saving was more consistent than the
speedup. On HANCITOR, peak temporary disk use rose from 192 to 218 MiB.

<details>
<summary>What changed and what was tested</summary>

The [prefilter](Internals.md#rule-execution) now reads fewer fields and
allocates a bitmap only when a literal matches. On one T001 slice, that cut
the bitmap count from 24,731 to 674. The rules sent to each worker shrank
from 7.22 to 5.30 MB. The test also includes narrower result queries and
faster batch insertion.

A Bloom filter slowed all three sample replays. Even when it ruled out
30,000 of 30,001 synthetic values, it took 29.7 ms against 28.2 ms for
the shared matcher alone.

| Input | CPU time (s) | Peak visible temporary files (MiB) |
|---|---:|---:|
| HANCITOR | 22.21 → 20.53 | 192 → 218 |
| T001 | 150.68 → 145.08 | 734 → 713 |
| SOC | 188.54 → 169.63 | 14 → 12 |

</details>

## Setup and method

The Mac had 64 GB of RAM and an internal SSD. On December 22, Zircolite used Python
3.14.11, SQLite 3.55.0, `evtx` 0.18.0, msgspec 0.23.0 and the compiled flattening kernel.
Both benchmark scripts sampled process-tree memory every 20 ms.

| Tool | Rules loaded | Rule source |
|---|---:|---|
| Zircolite | 4,527 | `rules_windows_merged.json` from SigmaHQ `f76bd01` |
| [RSigma](#rsigma-on-main) | 4,290 | 2,864 Windows rules from SigmaHQ `f76bd01` plus 1,426 Security variants |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | 4,703 | hayabusa-rules `dc3b911` |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | 3,641 | Built-in rules and mapped SigmaHQ `f76bd01` rules |

Run each Zircolite command once per input directory.

```sh
# Time Zircolite on the same input three times
pdm run python tools/tool-benchmark.py --events /path/to/corpus --runs 3 --warmup 1 --idle-cores 1

# Compare the current checkout with a checkout of 4.11.0 that has its own environment
pdm run python tools/throughput-benchmark.py --events /path/to/corpus \
  --ruleset rules/rules_windows_merged.json --modes auto --variants baseline current \
  --baseline-root /path/to/4.11.0 --baseline-python /path/to/4.11.0/.venv/bin/python \
  --warmup 1 --passes 5 --strict-parity
```

## Earlier measurements

These November 2026 tests used the code and rulesets available at the time.

### Large EVTX files

Limiting each [slice](Internals.md#slices-of-large-evtx-files) to 128 MiB or
65,536 records reduced T001 peak memory from 6.0 to 2.7 GiB. Reading a single
1 GiB Sysmon log in parallel cut wall time from 38.5 to 7.0 s. Limiting the
run to four workers took 10.7 s and cut peak memory from 1.9 to 0.9 GiB.

### Slice size

On a 157 MiB Sysmon log, switching from `--slice-size 128` to `--slice-size auto`
increased the slice count from three to ten. Wall time fell from 2.6 to 1.8 s.
CPU time rose from 5.8 to 11.5 s and peak memory from 0.7 to 1.5 GiB.
