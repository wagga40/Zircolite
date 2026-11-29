# Benchmark

Zircolite, [Hayabusa](https://github.com/Yamato-Security/hayabusa) and
[Chainsaw](https://github.com/WithSecureLabs/chainsaw) on the same Windows logs and machine,
each at its defaults with its own rules, in November 2026.

![Median wall time per tool. One channel: Zircolite 5.0 s, Hayabusa 23.2 s, Chainsaw 47.0 s. Eleven channels: Zircolite 19.2 s, Hayabusa 498.9 s, Chainsaw 176.5 s](pics/benchmark.svg)

## Results

Medians of three timed passes after one warm-up, with the range in brackets. Peak memory is
the median peak of the whole process tree.

### One channel

4 Sysmon EVTX files, 478 MB, 454,806 events, of which Zircolite's event filter keeps
452,554.

| Tool | Rules loaded | Wall time | Peak memory | Detections | Rules matched |
|------|-------------:|----------:|------------:|-----------:|--------------:|
| Zircolite | 4,538 | **5.0 s** (5.0–5.0) | 1,626 MiB | 162,362 | 108 |
| Hayabusa 4.4.0 | 4,689 (2,307 after its channel filter) | 23.2 s (23.0–23.3) | 767 MiB | 589,555 | 134 |
| Chainsaw 2.18.0 | 3,638 | 47.0 s (46.9–51.6) | 375 MiB | 41,548 | 100 |

### Eleven channels

8 EVTX files, seven forwarded-event logs and one Sysmon log: 13.3 GB, 1,868,682 events, of
which Zircolite's event filter keeps 1,720,383. Security holds 74% of them, then the two
PowerShell channels, Sysmon, WMI-Activity, TaskScheduler and five more.

| Tool | Rules loaded | Wall time | Peak memory | Detections | Rules matched |
|------|-------------:|----------:|------------:|-----------:|--------------:|
| Zircolite | 4,538 | **19.2 s** (18.9–19.3) | 6,082 MiB | 264,200 | 124 |
| Hayabusa 4.4.0 | 4,689 (4,440 after its channel filter) | 498.9 s (497.6–499.2) | 1,410 MiB | 703,920 | 182 |
| Chainsaw 2.18.0 | 3,638 | 176.5 s (176.1–177.6) | 1,173 MiB | 122,997 | 83 |

## Reading the numbers

- **The channel mix reorders the Rust tools.** Hayabusa's channel filter keeps 2,307 of its
  rules on one channel and 4,440 on eleven, and its time per event goes from 51 µs to 290 µs.
  Zircolite stays near 11 µs and Chainsaw near 103 µs on both (counting the events
  Zircolite's filter keeps).
- **Detection totals do not compare.** Each tool loads its own conversion of SigmaHQ.
  Hayabusa adds informational rules such as `Net Conn (Sysmon Alert)` that match most Sysmon
  events, and Chainsaw loads only what its mapping file can express. Rules matched are
  counted by Sigma id.
- **Zircolite's memory is a sum over its workers**, 8 and 10 here, chosen from the files,
  their [slices](Internals.md#slices-of-large-evtx-files) and the free RAM. The two others run
  as one process. `--no-parallel` runs one file at a time.
- **Start-up is included.** Python and the 9.4 MB default ruleset take most of the 0.40 s
  Zircolite needs for a 68 KiB EVTX file.
- **Zircolite has changed since.** The comparison was run before slices were bounded by
  size and sized for the input: [Large EVTX files](#large-evtx-files) gives today's time on
  one channel and memory on eleven.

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

Apple M1 Max (10 cores, 64 GB), macOS, Python 3.14.10 and SQLite 3.54.1 for Zircolite
(commit `a790666`), with the compiled flattening kernel. Logs and outputs on the internal SSD,
nothing else running.

The sections after the comparison were measured later, on that machine while it was shared
with other work. Runs alternated between the settings compared, and each started only once
other processes had used less than half a core for three seconds; some still overlapped
other work. Where CPU time is given, the user plus system time of the whole process tree,
it is the figure to read. Each section ran the default ruleset as shipped when it was
measured, so detection counts differ slightly from one section to another.

| Tool | Rules |
|------|-------|
| Zircolite | `rules/rules_windows_merged.json`, the default ruleset as shipped at that commit (SigmaHQ `05d1031`, 2026-10-21) |
| Hayabusa 4.4.0 | hayabusa-rules `97b3fd9` (2026-10-28) in its `rules/` directory |
| Chainsaw 2.18.0 | SigmaHQ `05d1031`: `rules`, `rules-emerging-threats` and `rules-threat-hunting`, plus Chainsaw's own `rules/`, through `mappings/sigma-event-logs-all.yml` |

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
```

Hayabusa's `-w` only skips its rule-selection prompt, keeping every level and the `standard`
profile; `-q`, `-Q` and `-K` drop the banner, error logs and colour.

`tools/tool-benchmark.py` runs the whole comparison on any logs and writes a JSON report
with every pass, each tool's version and rule count, and the commit of the Hayabusa and
Sigma rule checkouts. `tools/throughput-benchmark.py` compares Zircolite's own settings or
two checkouts. [`tools/README.md`](https://github.com/wagga40/Zircolite/tree/master/tools)
documents both.

</details>
