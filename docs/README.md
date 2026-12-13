# Zircolite

**Zircolite** runs Sigma detection rules over logs. It flattens events into an SQLite
database, turns each rule into an SQL query, and reports the events that match.

![How Zircolite works: logs are flattened into rows of an SQLite table, Sigma rules become SQL queries, and matching rows become detections](pics/how-it-works.svg)

It reads Windows EVTX (binary, XML and JSON), Auditd, Sysmon for Linux, EVTXtract, CSV, XML
and JSON, plain or compressed, and detects the format on its own.

## Quick start

Download the [standalone binary](Usage.md#standalone-binaries) for your platform from the
[releases](https://github.com/wagga40/Zircolite/releases) and unzip it. Replace
`sysmon.evtx` with the path to your log.

```shell
./Zircolite --events sysmon.evtx
```

To try the sample log included in the [source checkout](Usage.md#from-source), choose
[PDM](https://pdm-project.org/latest/) or [uv](https://docs.astral.sh/uv/).

```shell
git clone https://github.com/wagga40/Zircolite.git && cd Zircolite

# With PDM
pdm use -f 3.14 && pdm install
pdm run python3 zircolite.py --events tests/fixtures/sample_bitsadmin.evtx

# Or with uv
uv sync --python 3.14+gil
uv run python3 zircolite.py --events tests/fixtures/sample_bitsadmin.evtx
```

Expect one medium-severity Bitsadmin match in `detected_events.json`. For directories,
scan [each format separately](Usage.md#automatic-log-type-detection) and check **Files**
in the summary. Add `--package` to explore the events in the [Zircolite Viewer](Viewer.md).

## Which ruleset?

The default `rules/rules_windows_merged.json` covers Windows with or without Sysmon.
For Linux use `--ruleset rules/rules_linux.json`. For your own Sigma rules, pass a YAML
file or directory to `--ruleset`. See [rulesets and updates](Usage.md#rulesets-and-rules).

## Windows EVTX benchmark

On a 10-core Apple M1 Max, Zircolite scanned 454,806 events in **2.9 s** and
1,868,682 events in **16.9 s**. RSigma took **4.9 s** and **31.7 s** and used
the least memory of the four tools, peaking at 203 MiB and 298 MiB.
See the [full comparison](Benchmark.md#results) and the
[RSigma measurements and setup](Benchmark.md#rsigma-on-main).

## Contents

| Page | Covers |
|------|--------|
| [Usage](Usage.md) | Installation, [Docker](Usage.md#docker), scans, rulesets, input, output, configuration, troubleshooting, CLI reference |
| [Advanced](Advanced.md) | Field transforms, large datasets, filtering, templates |
| [Zircolite Viewer](Viewer.md) | Packages and the offline browser viewer |
| [Internals](Internals.md) | Architecture, rule execution, the package pipeline, SQLite behaviour, packaging |
| [Benchmark](Benchmark.md) | Wall time, CPU time, peak memory and detections for Zircolite, RSigma, Hayabusa and Chainsaw |

Contributing, building and releasing are covered in
[CONTRIBUTING.md](https://github.com/wagga40/Zircolite/blob/master/CONTRIBUTING.md).
