# Benchmark

Zircolite, [Hayabusa](https://github.com/Yamato-Security/hayabusa),
[Chainsaw](https://github.com/WithSecureLabs/chainsaw) and
[RSigma](https://github.com/timescale/rsigma) on the same Windows logs and machine, each at
its defaults with its own rules, in December 2026.

![Median wall time per tool. One channel: Zircolite 3.3 s, Hayabusa 19.9 s, Chainsaw 48.1 s, RSigma 35.0 s. Eleven channels: Zircolite 16.9 s, Hayabusa 102.2 s, Chainsaw 179.2 s, RSigma 268.7 s](pics/benchmark.svg)

## Results

Medians of three timed passes after one warm-up, with the range in brackets. CPU time is the
user plus system time of the whole process tree, and peak memory the median peak of that
tree.

### One channel

4 Sysmon EVTX files, 478 MB, 454,806 events, of which Zircolite's event filter keeps
452,554.

| Tool | Rules loaded | Wall time | CPU time | Peak memory | Detections | Rules matched |
|------|-------------:|----------:|---------:|------------:|-----------:|--------------:|
| Zircolite | 4,529 | **3.3 s** (3.2–3.4) | **22.4 s** | 1,791 MiB | 162,224 | 108 |
| Hayabusa 4.5.2 | 4,691 (2,309 after its channel filter) | 19.9 s (19.9–20.0) | 98.6 s | 460 MiB | 589,555 | 134 |
| Chainsaw 2.18.1 | 3,641 | 48.1 s (47.1–54.4) | 429.6 s | 375 MiB | 41,548 | 100 |
| RSigma 0.30.0 | 2,863 | 35.0 s (34.8–35.0) | 34.7 s | **103 MiB** | 162,225 | 109 |

### Eleven channels

8 EVTX files, seven forwarded-event logs and one Sysmon log: 13.3 GB, 1,868,682 events, of
which Zircolite's event filter keeps 1,720,383. Security holds 74% of them, then the two
PowerShell channels, Sysmon, WMI-Activity, TaskScheduler and five more.

| Tool | Rules loaded | Wall time | CPU time | Peak memory | Detections | Rules matched |
|------|-------------:|----------:|---------:|------------:|-----------:|--------------:|
| Zircolite | 4,529 | **16.9 s** (16.9–17.5) | **147.1 s** | 2,770 MiB | 264,200 | 124 |
| Hayabusa 4.5.2 | 4,691 (4,443 after its channel filter) | 102.2 s (101.1–102.5) | 639.7 s | 806 MiB | 703,920 | 182 |
| Chainsaw 2.18.1 | 3,641 | 179.2 s (179.1–185.2) | 1,623.8 s | 1,173 MiB | 122,997 | 83 |
| RSigma 0.30.0 | 2,863 | 268.7 s (265.8–269.5) | 267.7 s | **106 MiB** | 264,252 | 126 |

## Reading the numbers

- **Zircolite is the fastest and spends the least CPU.** Its workers together use 22.4 and
  147.1 CPU-seconds. RSigma, the most frugal of the others, needs 1.5 and 1.8 times as
  much, Hayabusa 4.4 times, Chainsaw 19 and 11 times.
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
- **Zircolite's memory is a sum over its workers**, 10 on both corpora, chosen from the
  files, their [slices](Internals.md#slices-of-large-evtx-files) and the free RAM. The others
  run as one process. `--no-parallel` runs one file at a time.
- **Start-up is included.** Python and the 9.5 MB default ruleset take most of the 0.43 s
  Zircolite needs for a 68 KiB EVTX file.

## Not compared

[Rustinel](https://github.com/Karib0u/rustinel) also runs Sigma rules, but on live endpoint
telemetry (ETW on Windows, eBPF on Linux, Endpoint Security on macOS). Its `replay` command
reads its own recordings, not EVTX files. [ChopChopGo](https://github.com/M00NLIG7/ChopChopGo)
reads Linux logs only.

## Large EVTX files

A [slice](Internals.md#slices-of-large-evtx-files) now closes at 128 MiB of file as well as
at 65,536 records, and a file read alone is cut into slices like one of many. Before and
after those two changes, on the two corpora above and on 450 EVTX files of 16 MiB each:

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

`--package` keeps every event for the [Zircolite Viewer](Viewer.md), so the event filter is
off and the run also writes Parquet.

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

`--timeline` writes every ingested record by default, so the event filter is off as it is
for packages. CSV in the standard profile, on the same two corpora:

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

Apple M1 Max (10 cores, 64 GB), macOS, logs and outputs on the internal SSD. The comparison
ran Zircolite 4.10.2 (commit `c392a00`) under Python 3.14.11 and SQLite 3.55.0, with the
compiled flattening kernel. The sections after it were measured in November 2026, on the
code of their time.

Every section was measured on that machine while it was shared with other work, so each run
started only once the machine had used less than one core for three seconds (half a core
for the sections after the comparison); some still overlapped other work. macOS's own
services keep about half a core busy. Where CPU time is given, the user plus system time of
the whole process tree, it is the figure to read. Each section ran the default ruleset as
shipped when it was measured, so detection counts differ slightly from one section to
another.

| Tool | Rules |
|------|-------|
| Zircolite | `rules/rules_windows_merged.json`, the default ruleset as shipped at that commit (SigmaHQ `5fe667d`, 2026-12-01) |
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
`map_values`, makes RSigma up to twice as slow with the same detections. RSigma's rows come
from a second run the same day, beside Zircolite, whose figures it reproduced within 5%.

The tools run in turn, in an order that rotates every pass, after a warm-up pass that fills
the page cache. Each run is timed from launch to exit while the memory of its process tree
is sampled every 20 ms. Detections are counted afterwards; a count that changed between
passes would stop the benchmark.

<details>
<summary>Commands, and how to reproduce</summary>

As `tools/tool-benchmark.py` runs them:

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
