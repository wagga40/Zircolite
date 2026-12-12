<p align="center">
  <img alt="Zircolite" src="pics/zircolite_400_opaque.png">
</p>

## Standalone Sigma-based detection for EVTX, Auditd, Sysmon for Linux, XML, CSV and JSON logs

[![python](https://img.shields.io/badge/python-3.12--3.14-blue)](https://www.python.org/)
![version](https://img.shields.io/badge/Architecture-64bit-red)

**Zircolite** runs [Sigma](https://github.com/SigmaHQ/sigma) rules over your logs. It
flattens events into SQLite, turns each rule into an SQL query and reports what matches,
offline, in one command.

![A Zircolite run in a terminal: the banner, the rules loading, a table of twelve high-severity detections, the run summary and the ATT&CK coverage](pics/Zircolite-v4-cli.webp)

- **Many log formats**, detected automatically: Windows EVTX (binary, XML, JSON), Auditd,
  Sysmon for Linux, EVTXtract, CSV, XML and JSON, plain or in gzip, bzip2, ZIP and 7-Zip
  archives.
- **Sigma rules as they are**: native YAML converted with pySigma, or the ready-made
  rulesets in `rules/`. Correlation rules included.
- **Fast**: a compiled flattening kernel, parallel workers and rule prefiltering; see the
  [benchmark](#benchmark).
- **Field processing**: split packed fields and run sandboxed Python transforms (Base64
  decoding, IOC extraction, LOLBin detection, …).
- **Exports**: JSON, CSV, and templates for Splunk, Elastic, OpenSearch, Timesketch, SARIF
  and ATT&CK Navigator.
- **Timeline**: chronological CSV or JSON lines for detections or every ingested event,
  with event descriptions, matching rules and correlation evidence ([`--timeline`](docs/Usage.md#timeline)).
- **Zircolite Viewer**: every event and detection in one zip that opens offline in a browser.

📖 Read the **[documentation](https://wagga40.github.io/Zircolite/)**, also in [`docs/`](docs).

## Install

**Standalone binary**, nothing to install: download the zip for your platform from the
[releases](https://github.com/wagga40/Zircolite/releases) (Linux x64 and ARM64, macOS Apple
silicon, Windows x64 and ARM64) and extract it. On macOS, clear the quarantine flag before
the first run: `xattr -dr com.apple.quarantine <extracted directory>`.

**Docker**:

```shell
docker pull wagga40/zircolite:latest
```

**From source**, with Python 3.12 to 3.14 and either [PDM](https://pdm-project.org/latest/)
or [uv](https://docs.astral.sh/uv/):

```shell
git clone https://github.com/wagga40/Zircolite.git
cd Zircolite

# With PDM
pdm use -f 3.14              # not 3.15 or a free-threaded build, which are not supported yet
pdm install                  # compiles the native flattening kernel when a C compiler is present

# Or with uv
uv sync --python 3.14+gil    # the same interpreter choice and compile step
```

[Installation](docs/Usage.md#requirements-and-installation) gives the steps for each
operating system: checksums, extraction, compilers and Docker permissions.

## Quick start

The examples run `python3 zircolite.py`. Start each one the way you installed Zircolite:

| Installed as | Start with |
|--------------|------------|
| Binary | `./Zircolite`, or `.\Zircolite.exe` on Windows |
| Source, PDM | `pdm run python3 zircolite.py` |
| Source, uv | `uv run python3 zircolite.py` |
| Docker | `docker run … wagga40/zircolite:latest`, with the logs mounted: see [Docker](docs/Usage.md#docker) |

```shell
# Windows logs, with the default ruleset (rules/rules_windows_merged.json)
python3 zircolite.py --events sysmon.evtx

# Linux logs: the format is detected
python3 zircolite.py --events auditd.log --ruleset rules/rules_linux.json

# Native Sigma rules, through pySigma pipelines
python3 zircolite.py --events logs/ --ruleset ./sigma/rules/windows/process_creation \
    --pipeline sysmon --pipeline windows-logsources

# Every event and detection, for the Zircolite Viewer
python3 zircolite.py --events logs/ --package

# Every ingested event in time order, for Timeline Explorer or a spreadsheet
python3 zircolite.py --events logs/ --timeline

# One row per detection
python3 zircolite.py --events logs/ --timeline detections.csv --timeline-scope detections
```

Detections go to `detected_events.json`. For logs to try it on, see
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).

> [!IMPORTANT]
> The default rulesets can contain noisy or slow rules.
> [Select rules for your environment](docs/Usage.md#why-you-should-build-your-own-rulesets),
> and update them with `python3 zircolite.py -U`.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pics/how-it-works-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/pics/how-it-works-light.svg">
  <img alt="How Zircolite works: logs are flattened into rows of an SQLite table, Sigma rules become SQL queries, and matching rows become detections" src="docs/pics/how-it-works-light.svg">
</picture>

## Zircolite Viewer

`--package` writes one zip holding every event of the run, with the detections and
correlation alerts linked to them. Extract it and open `index.html`: the viewer runs offline
in the browser, to search, filter and pivot through the events, the detections, the ATT&CK
matrix, logons and process trees, or to query them in SQL. Share a package as you would the
logs it came from. See [Zircolite Viewer](docs/Viewer.md).

![A tour of the Zircolite Viewer: the Overview, a critical detection and its events, a column filter and a column's rarest values, an event with its PowerShell command decoded and its process activity, the timeline, the ATT&CK matrix, entities, stacking, lateral movement and privileged sessions, the process tree and the SQL console](docs/pics/viewer-tour.webp)

## Benchmark

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pics/benchmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/pics/benchmark-light.svg">
  <img alt="Median wall time in seconds on a 10-core M1 Max. On one channel, Zircolite took 2.9, Hayabusa 19.9, Chainsaw 48.1 and RSigma 35.0. On eleven channels, Zircolite took 16.9, Hayabusa 102.2, Chainsaw 179.2 and RSigma 268.7." src="docs/pics/benchmark-light.svg">
</picture>

Zircolite used the least CPU time and the most memory on both inputs. With ten
workers, the process tree peaked at 1,600 MiB on one channel and 2,559 MiB on
eleven channels. Use `--no-parallel` to process one file at a time. Each tool
loads its own rules, so detection totals vary.

See the [benchmark setup](docs/Benchmark.md#setup-and-method) and the
[before-and-after results](docs/Benchmark.md#evtx-prefilter-and-worker-memory)
for three workloads, including 450 small EVTX files.

## Tutorials, references and related projects

Tutorials, written for earlier versions:

- **English**: [Sigma and Zircolite](https://holisticinfosec.io/post/2021-09-28-zircolite/), Russ McRee.
- **Spanish**: [Running Sigma rules on EVTX files](https://derechodelared.com/zircolite-ejecucion-de-reglas-sigma-en-ficheros-evtx/), César Marín.
- **French**: [Windows log investigation](https://www.it-connect.fr/zircolite-investigation-numerique-journaux-securite-windows/) and [Hack the Box challenge write-up](https://www.it-connect.fr/hack-the-box-sherlocks-tracer-solution/), IT-Connect.

References:

- [Florian Roth](https://github.com/Neo23x0/) cited Zircolite in his [**SIGMA Hall of Fame**](https://github.com/Neo23x0/Talks/blob/master/Sigma_Hall_of_Fame_20211022.pdf) at the October 2021 EU ATT&CK Workshop.
- Zircolite was cited and presented at [JSAC 2023](https://jsac.jpcert.or.jp/archive/2023/pdf/JSAC2023_workshop_sigma_jp.pdf).
- Research papers citing or using it:
  - **CIDRE Team**: [PWNJUTSU website](https://pwnjutsu.irisa.fr), [PWNJUTSU paper](https://hal.inria.fr/hal-03694719/document), [CERBERE: Cybersecurity Exercise for Red and Blue Team Entertainment, Reproducibility](https://centralesupelec.hal.science/hal-04285565/file/CERBERE_final.pdf)
  - **Universidad de la República**: [A Process Mining-Based Method for Attacker Profiling Using the MITRE ATT&CK Taxonomy](https://journals-sol.sbc.org.br/index.php/jisa/article/view/3902/2840)

Zircolite also runs inside [KAPE](https://github.com/EricZimmerman/KapeFiles/tree/master/Modules/Apps/GitHub)
and [Velociraptor](https://docs.velociraptor.app/exchange/artifacts/pages/windows.eventlogs.zircolite/).

## License

- The **code** is under the [GNU Lesser General Public License](https://www.gnu.org/licenses/lgpl-3.0.en.html).
- EVTX parsing uses [`evtx`](https://github.com/omerbenamram/pyevtx-rs) (pyevtx-rs), under the MIT or Apache-2.0 licence. Release packages list every bundled library and its licence in `THIRD_PARTY_LICENSES`.
- The **rules** keep the licence of their source: the SigmaHQ rules are under the [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md), and the community sources under the DRL 1.1, GPL 3.0, Apache License 2.0, MIT License or CC0 1.0, [each named here](https://github.com/wagga40/Zircolite-Rules-v2/blob/main/docs/sources.md). The texts are in [`rules/licenses/`](rules/licenses/). `rules_windows_all.json` combines them, each rule keeping its own. Release packages credit every ruleset in `THIRD_PARTY_LICENSES`.
