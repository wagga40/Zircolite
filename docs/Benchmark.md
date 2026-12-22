# Benchmark

Zircolite finished both Windows EVTX scans fastest and used the least CPU time.
Its ten workers and parent process used the most memory. [RSigma on `main`](#rsigma-on-main)
finished second on both scans and used the least memory, 203 MiB on one
channel and 298 MiB on eleven.

![Median wall time on one and eleven channels. Zircolite took 2.9 s and 16.9 s. RSigma took 4.9 s and 31.7 s. The tables below give all results.](pics/benchmark.svg)

## Results

These December 2026 measurements used the same logs and 10-core Apple M1 Max.
RSigma ran separately on December 13. The Zircolite, Hayabusa and Chainsaw
figures come from the earlier comparison. Each tool used its own rules, so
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
| Zircolite | **2.9** (2.9–3.0) | **20.7** | 1,600 | 162,224 | 108 |
| RSigma 0.31.0 (`main`) | 4.9 (4.89–4.95) | 33.1 | **203** | 162,225 | 109 |
| Hayabusa 4.5.2 | 19.9 (19.9–20.0) | 98.6 | 460 | 589,555 | 134 |
| Chainsaw 2.18.1 | 48.1 (47.1–54.4) | 429.6 | 375 | 41,548 | 100 |

### Eleven channels

**T001** has 1,868,682 events in seven forwarded-event logs and one Sysmon
file (13.3 GiB). Zircolite kept 1,720,383 after filtering.

| Tool | Wall time (s) | CPU (s) | Peak RSS (MiB) | Detections | Rules matched |
|---|---:|---:|---:|---:|---:|
| Zircolite | **16.9** (16.8–17.3) | **141.6** | 2,559 | 264,200 | 124 |
| RSigma 0.31.0 (`main`) | 31.7 (31.3–31.8) | 244.2 | **298** | 264,252 | 126 |
| Hayabusa 4.5.2 | 102.2 (101.1–102.5) | 639.7 | 806 | 703,920 | 182 |
| Chainsaw 2.18.1 | 179.2 (179.1–185.2) | 1,623.8 | 1,173 | 122,997 | 83 |

Hayabusa's default channel filter can miss events in mixed-channel files.
With `-A`, it took 109.6 s and found 711,188 detections from 211 rules.

## RSigma on main

The RSigma binary reported version 0.31.0. The benchmark used
[`main` at `5727894`](https://github.com/timescale/rsigma/commit/57278948b3edaee296c04e8fbe648ac07e6f2b2e)
and [SigmaHQ rules at `5fe667d`](https://github.com/SigmaHQ/sigma/commit/5fe667d1135e87fd0172173004ef7de4199927e4).
One `engine eval` invocation per dataset processed all its EVTX files with
parallel decoding. Timing included rule loading, evaluation and NDJSON
output without full event payloads.

Before timing, the script selected 2,863 Windows detection rules and built
the field mappings. For 1,426 process creation rules, it kept the Sysmon
event 1 version and added a variant for Security event 4688. This brought
the total to 4,289 loaded rules. Both variants share a Sigma ID and count
as one matched rule.

<details>
<summary>All six timed RSigma runs</summary>

| Dataset | Run | Wall time (s) | CPU (s) | Peak RSS (MiB) |
|---|---:|---:|---:|---:|
| HANCITOR | 1 | 4.95 | 33.4 | 201.5 |
| HANCITOR | 2 | 4.91 | 33.1 | 203.1 |
| HANCITOR | 3 | 4.89 | 33.1 | 203.7 |
| T001 | 1 | 31.65 | 244.4 | 292.7 |
| T001 | 2 | 31.33 | 240.4 | 304.1 |
| T001 | 3 | 31.76 | 244.2 | 298.3 |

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

## Compiled filter and literal search

A later test on December 22 compared `8fcd176` with `2cc6d67`. The newer one
gives the [compiled kernel](Internals.md#processing-modes) C types and hands it the event
filter's verdict, the prefilter's field scan and the literal search. It also skips a rule as
soon as the prefilter finds no event for it, and searches cheaper forms of slow regexes. Both
versions returned the same detections, and wrote the same Timesketch, timeline, package, CSV
and NDJSON exports on HANCITOR.

| Input | Wall time (s) | Time saved | CPU time (s) | CPU saved | Peak RSS (MiB) | Detections |
|---|---:|---:|---:|---:|---:|---:|
| HANCITOR | 2.53 → 2.44 | 3.5% | 18.5 → 17.0 | 8.0% | 1,496 → 1,458 | 162,224 |
| T001 | 14.96 → 13.17 | 12.0% | 130.3 → 115.0 | 11.7% | 2,692 → 2,702 | 264,202 |
| SOC, 450 files | 17.62 → 13.53 | 23.3% | 163.4 → 123.7 | 24.3% | 1,592 → 1,581 | 288,297 |

The two versions alternated for five runs each on HANCITOR and three on the others, after
one warm-up, with ten workers, 4,527 rules and JSON output. Arrows show the medians. Both
used `evtx` 0.18.0 and msgspec 0.23.0. The SOC files gain most: they are small, so
running the rules takes most of the time. The compiled literal search alone is 3.3 to 6.3
times faster than the Aho–Corasick automaton it replaces, on values from the three inputs.

## Fixed cost of each database

The same day, `8d527da` was compared with `bc0657c`, which lowers what every file or
slice costs whatever it holds. The compile checks of the
[prefilter](Internals.md#rule-execution) come from the analysis cache, a file's first columns
are declared in one statement, most rules without a candidate event are settled together, and
[short values](Internals.md#the-regexp-function) are searched by regex without a clock.
Detections were the same, and so were the exports listed above on HANCITOR.

| Input | Wall time (s) | Time saved | CPU time (s) | CPU saved | Peak RSS (MiB) | Detections |
|---|---:|---:|---:|---:|---:|---:|
| HANCITOR | 2.44 → 2.40 | 1.7% | 17.2 → 16.3 | 5.0% | 1,454 → 1,452 | 162,224 |
| T001 | 13.23 → 13.24 | none | 115.0 → 113.4 | 1.5% | 2,742 → 2,794 | 264,202 |
| SOC, 450 files | 13.46 → 12.57 | 6.6% | 124.0 → 116.1 | 6.4% | 1,587 → 1,586 | 288,297 |

HANCITOR ran fifteen times for each version, the others three, with the settings of the
previous test. One 16 MB file on its own went from 0.69 to 0.59 s.

## EVTX prefilter and worker memory

In a separate test, the optimized Zircolite build used **7.3–16.2% less peak
memory**. Both versions returned the same detections, including duplicate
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

The Mac had 64 GB of RAM and an internal SSD. The optimized build of Zircolite
4.11.0 used Python 3.14.11, SQLite 3.55.0, `evtx` 0.17.0 and the compiled
flattening kernel. Both benchmarks sampled process-tree memory every 20 ms.

| Tool | Rules loaded | Rule source |
|---|---:|---|
| Zircolite | 4,529 | `rules_windows_merged.json` from SigmaHQ `5fe667d` |
| [RSigma](#rsigma-on-main) | 4,289 | 2,863 Windows rules from SigmaHQ `5fe667d` plus 1,426 Security variants |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | 4,691 | hayabusa-rules `c09d0a4` |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | 3,641 | Built-in rules and mapped SigmaHQ `5fe667d` rules |

Run each Zircolite command once per input directory.

```sh
# Time Zircolite on the same input three times
pdm run python tools/tool-benchmark.py --events /path/to/corpus --runs 3 --warmup 1 --idle-cores 1

# Compare the current checkout with a checkout of 003f611
pdm run python tools/throughput-benchmark.py --events /path/to/corpus \
  --ruleset rules/rules_windows_merged.json --modes auto --variants baseline current \
  --baseline-root /path/to/003f611 --warmup 1 --passes 5 --strict-parity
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

### Packages and the viewer

Creating a [viewer package](Viewer.md) took 8.1 s on HANCITOR and 45.5 s on
T001. Both opened in Chromium in 1.9 s. On T001, `--package-explore-index`
made paging 3.5 times faster and host, channel or EventID lookups up to twice
as fast. The ZIP grew by 4.6%.

### All-events timeline export

| Standard CSV export | HANCITOR | T001 |
|---|---:|---:|
| Detections only | 7.4 s, 126 MB | 22.0 s, 825 MB |
| All events (default) | 8.5 s, 421 MB | 42.9 s, 6.25 GB |
