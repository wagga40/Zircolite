# Benchmark

Zircolite finished both Windows EVTX scans fastest and used the least CPU time. Its 18
workers and parent process also used the most memory. RSigma on `main` came second on both.
[Its 0.31.0 release](#two-versions-of-rsigma) used the least memory and took the longest.

![Median wall time on one and eleven channels. Zircolite 4.12.0 took 1.4 s and 5.2 s. RSigma on main took 2.8 s and 15.6 s. The tables below give all results.](pics/benchmark.svg)

## Results

All four tools, each in two versions, ran in one session on December 25, 2026, on the same logs
and the same 18-core Apple M5 Pro. Each used its own rules, so detection counts alone
do not show which tool has better coverage.

Times and memory are medians of three runs after one warm-up. Wall time includes startup, with
the range in parentheses. CPU time and peak resident memory (RSS) cover the parent process and
all workers.

### One channel

**HANCITOR**: 454,806 events in four Sysmon files (478 MiB). Zircolite kept 452,554 after
filtering.

| Tool | Wall time (s) | CPU (s) | Peak RSS (MiB) | Detections | Rules matched |
|---|---:|---:|---:|---:|---:|
| Zircolite 4.12.0 | **1.4** (1.38–1.40) | **15.5** | 2,148 | 162,224 | 108 |
| Zircolite 4.11.0 | 1.5 (1.52–1.55) | 20.1 | 2,420 | 162,224 | 108 |
| RSigma 0.31.0 (`main`) | 2.8 (2.71–2.81) | 25.5 | 228 | 162,225 | 109 |
| Hayabusa 4.6.0 | 9.6 (9.41–9.62) | 40.7 | 539 | 589,555 | 134 |
| Hayabusa 4.5.2 | 10.5 (10.50–10.54) | 66.6 | 533 | 589,555 | 134 |
| Chainsaw 2.18.3 | 19.0 (18.9–19.2) | 303.8 | 381 | 41,612 | 101 |
| Chainsaw 2.18.1 | 20.7 (20.4–20.9) | 324.8 | 405 | 41,548 | 100 |
| RSigma 0.31.0 (release) | 24.7 (24.7–24.8) | 24.5 | **142** | 162,225 | 109 |

### Eleven channels

**T001**: 1,868,682 events in seven forwarded-event logs and one Sysmon file (13.3 GiB).
Zircolite kept 1,720,383 after filtering.

| Tool | Wall time (s) | CPU (s) | Peak RSS (MiB) | Detections | Rules matched |
|---|---:|---:|---:|---:|---:|
| Zircolite 4.12.0 | **5.2** (5.15–5.17) | **80.0** | 4,231 | 264,202 | 125 |
| Zircolite 4.11.0 | 6.5 (6.46–6.56) | 100.5 | 4,257 | 264,202 | 125 |
| RSigma 0.31.0 (`main`) | 15.6 (15.5–15.6) | 185.1 | 382 | 264,254 | 127 |
| Hayabusa 4.6.0 | 33.4 (33.3–33.4) | 220.1 | 840 | 704,256 | 184 |
| Hayabusa 4.5.2 | 50.3 (50.3–50.6) | 455.3 | 904 | 704,256 | 184 |
| Chainsaw 2.18.3 | 79.0 (78.6–79.0) | 1,226.8 | 1,192 | 122,999 | 84 |
| Chainsaw 2.18.1 | 77.9 (77.4–78.4) | 1,207.8 | 1,207 | 122,997 | 83 |
| RSigma 0.31.0 (release) | 164.1 (163.0–165.4) | 163.4 | **145** | 264,254 | 127 |

Hayabusa's default channel filter can miss events in mixed-channel files. With `-A`, one run of
4.6.0 took 43.4 s and found 711,524 detections from 213 rules.

## Two versions of Hayabusa and Chainsaw

- **Hayabusa 4.6.0** took 9% less time than 4.5.2 on HANCITOR and 34% less on T001, for 39% and 52%
  less CPU time. Both had the same rule files. 4.6.0 leaves out the 291 rules that need file or
  registry auditing unless `-L` is given. Both versions report the same detection counts here.
- **Chainsaw 2.18.3** took 8% less time than 2.18.1 on HANCITOR and 1% more on T001. It also
  matches boolean fields such as `Initiated`, which adds one rule and 64 detections on HANCITOR.
  Both had the same rules, each with the mapping file of its release.

## Two versions of RSigma

Both report version 0.31.0. The release is the archive published on December 12. The other was
built from [`main` at `2359437`](https://github.com/timescale/rsigma/commit/2359437d2c6251d92ca72ef2f502f3460f4ea586),
its latest commit on December 25. They ran the same rules, processed every record and found the
same number of detections.

- `main` reads all the EVTX files of a dataset in one `engine eval` call, with parallel decoding.
- The release reads one file per call, on one core, so it ran once per file, one after another.
  It yields records in the nested shape of their XML, and a jq filter lifts the fields the rules
  name. The time of that filter is part of its results.

The two use similar CPU time: `main` is faster because it spreads the work over the cores.
Timing covers rule loading, evaluation and NDJSON output without full event payloads.

Each loaded 4,290 rules: 2,864 Windows rules, of which the 1,426 process creation rules have a
Sysmon event 1 version and a second one for Security event 4688. Both versions of a rule count as
one matched rule. The [benchmark tool guide](https://github.com/wagga40/Zircolite/tree/master/tools#tool-benchmarkpy)
gives the commands.

## Changes since 4.11.0

The same day, the two Zircolite versions of the tables above also ran against each other alone,
each with the libraries its own lock file pins. Both used the same 4,527 rules and found
identical detections, row IDs and match order included.

| Input | Wall time (s) | Time saved | CPU time (s) | CPU saved | Peak RSS (MiB) |
|---|---:|---:|---:|---:|---:|
| HANCITOR | 1.71 → 1.54 | 9.9% | 23.1 → 17.7 | 23.2% | 2,419 → 2,160 |
| T001 | 7.40 → 5.83 | 21.2% | 114.7 → 90.7 | 20.9% | 4,249 → 4,317 |
| SOC, 450 files | 9.02 → 6.34 | 29.7% | 146.4 → 102.4 | 30.1% | 2,825 → 2,609 |

The versions alternated after one warm-up: nine runs each on HANCITOR, five on the others. T001
is the exception on memory, with a peak 1.6% higher.

Most of the gain comes from [running the rules](Internals.md#rule-execution): the
[compiled kernel](Internals.md#processing-modes) now searches for their literals, rules without a
candidate event are settled together, and [regexes](Internals.md#the-regexp-function) are searched
in cheaper forms. Small files gain most, since rules take most of their time.

## Packages and the viewer

Medians of three runs of 4.12.0 after one warm-up. Each run also wrote its detections as JSON.

| Output | HANCITOR | T001 |
|---|---:|---:|
| JSON detections alone | 1.4 s | 5.9 s |
| With a CSV timeline of the detections | 1.9 s, 126 MB | 7.0 s, 825 MB |
| With a CSV timeline of every event (default) | 2.3 s, 404 MB | 13.4 s, 6.18 GB |
| With a [viewer package](Viewer.md) | 2.7 s, 34 MB | 19.7 s, 192 MB |

In November, on a 10-core M1 Max, both packages opened in Chromium in 1.9 s. On T001,
`--package-explore-index` made paging 3.5 times faster and host, channel or EventID lookups up to
twice as fast, for a zip 4.6% larger.

## Setup and method

The Mac had 64 GB of RAM and an internal SSD. Zircolite 4.12.0 ran from commit `714cbb6`, with
Python 3.14.11, SQLite 3.55.0, `evtx` 0.18.0, msgspec 0.23.0 and the compiled flattening kernel.
Release 4.11.0 used the same Python and SQLite, `evtx` 0.17.0 and its own compiled kernel. Except
in the comparison with 4.11.0 alone, each run waited until the machine had used less than one core
for three seconds. Memory was sampled every 20 ms.

Compare figures within a table only. The same T001 run took up to 15% longer in the sessions of the
other tables than in the results above. Results published before December 25 came from another machine.

| Tool | Rules loaded | Rule source |
|---|---:|---|
| Zircolite, both versions | 4,527 | `rules_windows_merged.json` from [SigmaHQ `f76bd01`](https://github.com/SigmaHQ/sigma/commit/f76bd016a2a63de3c87ac88324b4a875ae137435) |
| [RSigma](#two-versions-of-rsigma), both versions | 4,290 | SigmaHQ `f76bd01` |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | 4,412 (4.5.2: 4,703) | hayabusa-rules `259081a` |
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw), both versions | 3,641 | Built-in rules and mapped SigmaHQ `f76bd01` rules |

Run each command once per input directory:

```shell
# Time this checkout and 4.11.0 three times. The tool guide lists the options for the other tools.
pdm run python tools/tool-benchmark.py --events /path/to/corpus --runs 3 --warmup 1 --idle-cores 1 \
  --baseline-root /path/to/4.11.0 --baseline-python /path/to/4.11.0/.venv/bin/python

# Compare this checkout with a checkout of 4.11.0 that has its own environment
pdm run python tools/throughput-benchmark.py --events /path/to/corpus \
  --ruleset rules/rules_windows_merged.json --modes auto --variants baseline current \
  --baseline-root /path/to/4.11.0 --baseline-python /path/to/4.11.0/.venv/bin/python \
  --warmup 1 --passes 5 --strict-parity
```
