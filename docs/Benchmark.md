# Benchmark

This December 2026 comparison runs Zircolite,
[Hayabusa](https://github.com/Yamato-Security/hayabusa),
[Chainsaw](https://github.com/WithSecureLabs/chainsaw) and
[RSigma](https://github.com/timescale/rsigma) on the same Windows logs and machine.
Each tool uses its default settings and its own rules. A separate
[before-and-after comparison](#evtx-prefilter-and-worker-memory) measures the
effect of Zircolite's optimizations on three workloads.

![Median wall time in seconds. On one channel, Zircolite took 2.9, Hayabusa 19.9, Chainsaw 48.1 and RSigma 35.0. On eleven channels, Zircolite took 16.9, Hayabusa 102.2, Chainsaw 179.2 and RSigma 268.7.](pics/benchmark.svg)

## Results

Each figure is the median of three timed passes after one warm-up. Wall times
include startup and show the range in parentheses. CPU time sums user and system
time across the process tree. Peak memory is the median of the three process-tree
RSS peaks. Only Zircolite was rerun after the optimizations. The other tools
retain their December measurements on the same inputs.

### One channel

HANCITOR contains 454,806 events in four Sysmon EVTX files (478 MiB).
Zircolite's event filter keeps 452,554.

| Tool | Rules loaded | Wall time | CPU time | Peak memory | Detections | Rules matched |
|------|-------------:|----------:|---------:|------------:|-----------:|--------------:|
| Zircolite | 4,529 | **2.9 s** (2.9–3.0) | **20.7 s** | 1,600 MiB | 162,224 | 108 |
| Hayabusa 4.5.2 | 4,691 (2,309 after its channel filter) | 19.9 s (19.9–20.0) | 98.6 s | 460 MiB | 589,555 | 134 |
| Chainsaw 2.18.1 | 3,641 | 48.1 s (47.1–54.4) | 429.6 s | 375 MiB | 41,548 | 100 |
| RSigma 0.30.0 | 2,863 | 35.0 s (34.8–35.0) | 34.7 s | **103 MiB** | 162,225 | 109 |

### Eleven channels

T001 contains 1,868,682 events in seven forwarded-event logs and one Sysmon log
(13.3 GiB). Zircolite's event filter keeps 1,720,383. Security accounts for 74%
of the retained events, followed by the two PowerShell channels, Sysmon,
WMI-Activity, TaskScheduler and five more.

| Tool | Rules loaded | Wall time | CPU time | Peak memory | Detections | Rules matched |
|------|-------------:|----------:|---------:|------------:|-----------:|--------------:|
| Zircolite | 4,529 | **16.9 s** (16.8–17.3) | **141.6 s** | 2,559 MiB | 264,200 | 124 |
| Hayabusa 4.5.2 | 4,691 (4,443 after its channel filter) | 102.2 s (101.1–102.5) | 639.7 s | 806 MiB | 703,920 | 182 |
| Chainsaw 2.18.1 | 3,641 | 179.2 s (179.1–185.2) | 1,623.8 s | 1,173 MiB | 122,997 | 83 |
| RSigma 0.30.0 | 2,863 | 268.7 s (265.8–269.5) | 267.7 s | **106 MiB** | 264,252 | 126 |

## Reading the numbers

- **Zircolite had the shortest wall time and used the least CPU** on both inputs.
  Its processes used 20.7 CPU-seconds on HANCITOR and 141.6 on T001. RSigma
  used 1.7 and 1.9 times as much CPU time respectively, Hayabusa 4.8 and 4.5
  times, and Chainsaw 20.8 and 11.5 times.
- **RSigma runs on one core.** `engine eval` reads a single file, so the eight files of
  eleven channels ran one after another, and its wall time is its CPU time. It holds the
  least memory, about 105 MiB.
- **Hayabusa got five times faster on eleven channels.** 4.5.2 matches long lists of
  `contains` alternatives together: 102.2 s against 498.9 s for 4.4.0 in November, with the
  same detections. Hayabusa enables a rule only for the channels it finds, and reads a
  file's channel from its first record, so on forwarded-event logs, which mix channels,
  some rules miss the events they are for. Its guide recommends `-A` for such files. With
  it, Hayabusa took 109.6 s (108.1–111.8) and found 711,188 detections from 211 rules.
- **Detection totals do not compare, except Zircolite's and RSigma's.** Hayabusa adds
  informational rules such as `Net Conn (Sysmon Alert)` that match most Sysmon events, and
  Chainsaw loads only what its mapping file can express. RSigma runs the SigmaHQ revision
  Zircolite's default ruleset was built from, through the same log-source routes, and every
  rule both load matches as many events in each. It also matches `Sysmon Configuration
  Modification`, `WMI Persistence` and `Mimikatz Use`, which search for
  [keywords](Usage.md#keyword-search) anywhere in an event: Zircolite runs such rules from
  Sigma YAML, but its shipped rulesets carry none. Rules matched are counted by Sigma id.
- **Zircolite's peak memory includes the parent and all ten workers.** Zircolite
  selected the worker count from the files, their
  [slices](Internals.md#slices-of-large-evtx-files) and free RAM. The other tools
  each ran as one process. `--no-parallel` runs one file at a time.
- **Startup matters on small files.** With the analysis cache warm, Zircolite
  took 0.48 s to load the default ruleset and scan the 68 KiB
  `tests/fixtures/sample_bitsadmin.evtx` file.

## Not compared

[Rustinel](https://github.com/Karib0u/rustinel) also runs Sigma rules, but on live endpoint
telemetry (ETW on Windows, eBPF on Linux, Endpoint Security on macOS). Its `replay` command
reads its own recordings, not EVTX files. [ChopChopGo](https://github.com/M00NLIG7/ChopChopGo)
reads Linux logs only.

## EVTX prefilter and worker memory

Across the three inputs, **peak memory fell 7.3–16.2%** and the JSON detections
matched in every run. The comparison measures the [prefilter](Internals.md#rule-execution),
narrower result reads, batch insertion and smaller worker payloads together.
Both versions ran the same 4,529 Windows rules with JSON output, the compiled
kernel and ten automatically selected process workers.

| Input | Wall time (s) | Time saved | Peak RSS (MiB) | Memory saved | Detections |
|---|---:|---:|---:|---:|---:|
| HANCITOR, one channel | 3.23 → 2.92 | 9.6% | 1,786 → 1,603 | 10.2% | 162,224 |
| T001, eleven channels | 18.03 → 17.43 | 3.3% | 2,756 → 2,555 | 7.3% | 264,200 |
| SOC, 450 files | 22.18 → 20.00 | 9.8% | 1,999 → 1,675 | 16.2% | 288,297 |

Each arrow goes from the median for commit `003f611` to the optimized median.
Percentages use unrounded medians. These five-pass measurements were taken
separately from the three-pass tool comparison above.

The largest memory saving was on the 450 SOC files (7.12 GiB, 1,698,310 events),
where each worker repeatedly builds the prefilter. T001 wall times varied from
17.71 to 19.68 seconds before and 16.96 to 18.73 seconds after. Its 3.3% time
saving is less certain than its 7.3% memory saving. An earlier round before the
schema-change guard and legacy-rule check gave 18.56 → 18.72 seconds and
2,765 → 2,571 MiB. In that round, setup and ingestion varied enough to outweigh
shorter prefilter and query times.

| Input | CPU time (s) | Peak visible temporary files (MiB) |
|---|---:|---:|
| HANCITOR | 22.21 → 20.53 | 192 → 218 |
| T001 | 150.68 → 145.08 | 734 → 713 |
| SOC | 188.54 → 169.63 | 14 → 12 |

CPU time fell on all three inputs. HANCITOR used more temporary disk space.
The sampled peaks ranged from 154 to 232 MiB before and 182 to 271 MiB after.
These figures exclude unlinked spools and depend on when workers finish.

The throughput benchmark ran one warm-up and five interleaved measured passes
per version, with separate warm analysis caches. It sampled process-tree RSS
and visible temporary files every 20 ms. Every pass agreed on ingested and
filtered event counts and on complete JSON results, including rule metadata,
duplicate matches, row IDs and order within each result. Whole results can
arrive in different orders from parallel files.

```sh
python tools/throughput-benchmark.py --events /path/to/corpus \
  --ruleset rules/rules_windows_merged.json --modes auto --variants baseline current \
  --baseline-root /path/to/003f611 --warmup 1 --passes 5 --strict-parity
```

**Where the memory went.** For the 4,529 rules the pickled ruleset sent to
workers shrank from 7.22 to 5.30 MB. On one T001 slice the number of literal
bitmaps fell from 24,731 to 674 and the field automata from 15.38 to 8.11 MiB.
These are component measurements from a single worker, separate from the
process-tree peaks above.

**Bloom filter experiment.** Following [RSigma's guidance on substring
filters](https://rsigma.io/guide/performance-tuning/), a Cython prototype
tested one three-character prefix per needle with two hashes and 8 KiB per
field. It passed short or non-ASCII patterns through to the existing matcher.
Replaying cache misses from one SOC file, one T001 slice and one HANCITOR
slice eliminated 186 of 1,581 searches, 497 of 12,227 and 5 of 199 respectively.
Including construction, none of those replays got faster. Even with 5,000
synthetic patterns sharing a prefix, rejecting 30,000 of 30,001 values took
29.7 ms against 28.2 ms for the shared matcher alone. The prototype stayed
out of the runtime.

## Large EVTX files

The November 2026 measurements below cover two earlier changes. A
[slice](Internals.md#slices-of-large-evtx-files) closes at 128 MiB or 65,536
records, whichever comes first. Zircolite also slices a file read alone.
The same three inputs were measured before and after those changes.

| Median of five | Before | After |
|---|---:|---:|
| One channel | 5.1 s, 1.6 GiB | 4.5 s, 1.6 GiB |
| Eleven channels | 19.8 s, 6.0 GiB | 18.2 s, 2.7 GiB |
| CPU time, eleven channels | 158.7 s | 147.4 s |
| 450 files, median of two | 35.9 s, 1.9 GiB | 22.1 s, 2.0 GiB |
| CPU time, 450 files | 300.4 s | 181.9 s |

Each cell gives wall time and the peak memory of the process tree. On eleven channels the
size bound turns 33 working databases into 107, and the heaviest shrink from 330 to
110 MiB. The 450 files gain from what a worker keeps of the
[prefilter](Internals.md#rule-execution) between two databases.

A file read alone used one core for everything but its parsing. In slices it holds one
database per worker, so its peak follows the worker count, ten by default on this machine:

| Median of three, one file alone | Read whole | In slices | In slices, `-w 4` |
|---|---:|---:|---:|
| Sysmon log, 1 GiB | 38.5 s, 1.2 GiB | 7.0 s, 1.9 GiB | 10.7 s, 0.9 GiB |
| Forwarded events, 2 GiB | 16.8 s, 1.2 GiB | 4.3 s, 2.2 GiB | 5.2 s, 1.0 GiB |
| Sysmon log, 157 MiB, in 3 slices | 4.1 s, 0.3 GiB | 2.7 s, 0.7 GiB | |

Detections were identical in every run.

### Slice size

`--slice-size auto` cuts smaller than 128 MiB when the input holds less than one
[slice per core](Internals.md#slices-of-large-evtx-files). Against `--slice-size 128`, the
cut every run had before, on ten cores:

| Median of four, one file alone | 128 MiB | `auto` |
|---|---:|---:|
| Sysmon, 157 MiB, 144,795 records | 2.6 s, 0.7 GiB, 3 slices | 1.8 s, 1.5 GiB, 10 slices |
| Sysmon, 64 MiB, 49,400 records | 2.0 s, 0.2 GiB, whole | 1.4 s, 0.7 GiB, 4 slices |
| Security, 42 MiB, 67,180 records | 1.8 s, 0.2 GiB, whole | 1.5 s, 0.5 GiB, 3 slices |
| One channel, four files, 478 MiB, median of three | 4.9 s, 1.6 GiB, 8 databases | 3.5 s, 1.8 GiB, 15 databases |

The time is bought with CPU time, since each worker loads the ruleset: 5.8 against 11.5
CPU-seconds on the first row, 20.2 against 22.4 on the last. Cut finer still, the 64 MiB
file takes 1.4 s in seven slices and 1.5 s in twelve, which is why `auto` stops at 16 MiB.
Eleven channels and the 1,692 mixed files hold more than a slice per core on this machine:
they are cut at 128 MiB as before and take the same time (19.4 against 19.6 s on the 1,692
files).

For a machine short of memory, Zircolite was told it had 8 cores, 8 GiB of memory and 3 GiB
free, on eleven channels:

| Median of two | Databases | Wall time | Peak memory |
|---|---:|---:|---:|
| Before, the run judged by its largest file | 8 | 107 s | 1.5 GiB |
| Judged by its slices, `--slice-size 128` | 107 | 26.7 s | 1.5 GiB |
| Judged by its slices, `auto`, here 64 MiB | 214 | 21.3 s | 1.8 GiB |

A 2 GiB file is more than a worker can be given with 3 GiB free, so the files used to be
read one at a time, each in one database. Their slices fit: five workers read them at
128 MiB, and at 64 MiB the memory estimate lets seven start. Only the figures the tool read
were changed. The machine itself was short of nothing, so this shows the scheduling and not
the paging a smaller machine could add. Detections were identical in every run of this
section.

## Packages and the viewer

The November 2026 package tests used `--package` to keep every event for the
[Zircolite Viewer](Viewer.md). This disables the event filter and writes Parquet.

| Median of three | One channel | Eleven channels |
|---|---:|---:|
| Events packaged | 454,806 | 1,868,682 |
| Detections only | 4.9 s, 1.6 GiB | 19.2 s, 5.9 GiB |
| With `--package` | 8.1 s, 1.7 GiB | 45.5 s, 7.4 GiB |
| Package zip | 32 MiB | 181 MiB |
| Viewer ready in Chromium | 1.9 s | 1.9 s |

The viewer is ready as fast on either package. With `--package-explore-index`, paging
through all events of the eleven-channel package is about 3.5 times faster, and pivoting on
a host, channel or EventID up to 2 times faster, for a zip 4.6% larger.

## All-events timeline export

The November 2026 timeline tests used CSV with the standard profile on both
corpora. By default, `--timeline` writes every ingested record and disables the
event filter.

| Median of three | One channel | Eleven channels |
|---|---:|---:|
| Records ingested | 454,806 | 1,868,682 |
| No timeline | 4.9 s, 1.6 GiB | 20.6 s, 6.0 GiB |
| `--timeline-scope detections` | 7.4 s, 1.6 GiB, 126 MB | 22.0 s, 6.3 GiB, 825 MB |
| `--timeline` (all events) | 8.5 s, 1.8 GiB, 421 MB | 42.9 s, 6.7 GiB, 6.25 GB |

Each cell gives wall time, peak memory of the process tree and the size of the timeline file
in decimal units. The detection timeline holds 162,224 and 263,999 rows. Wall times stayed
within 0.6 s of the median. The merge does not grow with its input: merging 20,000, 200,000
and 2,000,000 rows sharing a timestamp peaked at 1.19 MB of traced Python allocations each
time.

## Setup and method

All runs used a 10-core Apple M1 Max with 64 GB of memory and the internal SSD
for logs and output. The optimized Zircolite runs used Python 3.14.11,
SQLite 3.55.0, `evtx` 0.17.0 and the compiled flattening kernel.

- **Tool comparison.** The Zircolite rows use 4.10.2 with the optimizations
  applied to `003f611` (source fingerprint `4eb36e11196a`). The earlier December
  tool runs used Zircolite at `c392a00` and the same Windows ruleset. Before
  each pass the script waited for CPU use to stay below one core for three
  seconds. Other work could still start during a pass.
- **EVTX prefilter and worker memory.** Both versions used the same interpreter,
  dependencies and rule file. The throughput benchmark alternated their
  execution order and included `--performance-json`. It ran without the
  idle-CPU check.
- **Large EVTX files, packages and timeline exports.** These November 2026
  experiments used the code and default rulesets of their time. They waited
  for CPU use to stay below half a core for three seconds. Detection totals
  can differ slightly across ruleset revisions.

| Tool | Rules |
|------|-------|
| Zircolite | `rules/rules_windows_merged.json` (SigmaHQ `5fe667d`, 2026-12-01, ruleset SHA-256 prefix `eff965c2ed9a`) |
| Hayabusa 4.5.2 | hayabusa-rules `c09d0a4` (2026-12-01) in its `rules/` directory |
| Chainsaw 2.18.1 | SigmaHQ `5fe667d`: `rules`, `rules-emerging-threats` and `rules-threat-hunting`, plus Chainsaw's own `rules/`, through `mappings/sigma-event-logs-all.yml` |
| RSigma 0.30.0 | SigmaHQ `5fe667d`: the Windows detection rules of the same three directories whose log source can be routed, 2,863 of them |

RSigma ships no rules and no mapping for EVTX files. It reads each record in the nested
shape of its XML (`Event.EventData.Image`), which Sigma rules do not name, and its built-in
pipelines expect events that are already flat. `tools/tool-benchmark.py` gives it what
Chainsaw's mapping file gives Chainsaw: a jq filter that lifts the `System` and `EventData`
fields beside the record, and a pipeline that confines each rule to the channels and event
IDs of its log source. The routes are those of the pySigma Sysmon and Windows pipelines
Zircolite's rulesets are built from, with Security 4688 for process creation. The 17 rules
they cannot route are left out: 15 whose category, such as `file_access`, no Windows log
records, and 2 for channels pySigma does not map.

The filter runs on every event and its time counts against RSigma, so it changes only what
the rules read. A filter that rewrites every field, through jq's `with_entries` or
`map_values`, makes RSigma up to twice as slow with the same detections. RSigma's
rows come from a second run alongside the earlier Zircolite build. That build's
timings were within 5% of its first run.

The script rotates tool order between passes when comparing multiple tools.
It times each process from launch to exit and samples process-tree RSS every
20 ms. It counts detections and distinct matching rules afterwards and stops
if either count changes between passes.

<details>
<summary>Commands, and how to reproduce</summary>

To repeat the Zircolite measurements, run this once per corpus with the
compiled kernel installed.

```sh
python tools/tool-benchmark.py --events /path/to/corpus --runs 3 --warmup 1 --idle-cores 1
```

The comparison script runs the following commands for each selected tool.

```shell
# Zircolite
python3 zircolite.py -e TEST_CORPUS/ -r rules/rules_windows_merged.json -o zircolite.json -l zircolite.log

# Hayabusa, from its own directory
./hayabusa dfir-timeline -d TEST_CORPUS/ -w -q -Q -K -C -t jsonl -o hayabusa.jsonl

# Chainsaw, from its own directory
./chainsaw --no-banner hunt TEST_CORPUS/ -s sigma/rules -s sigma/rules-emerging-threats \
    -s sigma/rules-threat-hunting -r rules/ --mapping mappings/sigma-event-logs-all.yml \
    --jsonl -o chainsaw.jsonl

# RSigma, once per EVTX file, with the rules, pipeline and jq filter the script prepares
./rsigma engine eval --config config.yml --rules rules/ --pipeline pipeline.yml \
    --jq "$EVTX_FILTER" --event @TEST_CORPUS/file.evtx \
    --output-format ndjson --color never --output rsigma.ndjson
```

Hayabusa's `-w` only skips its rule-selection prompt, keeping every level and the `standard`
profile; `-q`, `-Q` and `-K` drop the banner, error logs and colour.

`tools/tool-benchmark.py` runs the whole comparison on any logs and writes a JSON report
with every pass, each tool's version and rule count, the rules RSigma was given and left
out, and the commit of the Hayabusa and Sigma rule checkouts. `--idle-cores` holds each run
until the machine is quiet. `tools/throughput-benchmark.py` compares Zircolite's own
settings or two checkouts. [`tools/README.md`](https://github.com/wagga40/Zircolite/tree/master/tools)
documents both.

</details>
