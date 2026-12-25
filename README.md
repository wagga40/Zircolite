<p align="center">
  <img alt="Zircolite" src="pics/zircolite_400_opaque.png">
</p>

## Standalone Sigma-based detection for EVTX, Auditd, Sysmon for Linux, XML, CSV and JSON logs

[![python](https://img.shields.io/badge/python-3.12--3.14-blue)](https://www.python.org/)
![Architecture](https://img.shields.io/badge/Architecture-64bit-red)

**Zircolite** runs [Sigma](https://github.com/SigmaHQ/sigma) rules over your logs. It
flattens events into SQLite, turns each rule into an SQL query and reports what matches,
offline, in one command.

![Zircolite scans a Sysmon log in the terminal and shows three high-severity alerts, the run summary and ATT&CK coverage](pics/Zircolite-v4-cli-teal.webp)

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
- **[Timeline](docs/Usage.md#timeline)**: every event, or only the detections, in time order as
  CSV or JSON lines.
- **[Zircolite Viewer](#zircolite-viewer)**: every event and detection in one zip that opens
  offline in a browser.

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

The included Sysmon sample produces one medium-severity Bitsadmin match in
`detected_events.json`:

```shell
python3 zircolite.py --events tests/fixtures/sample_bitsadmin.evtx
```

From source, prefix the commands with `pdm run` or `uv run`. With the binary, type `./Zircolite`
or `.\Zircolite.exe` instead of `python3 zircolite.py`. [Docker](docs/Usage.md#docker) needs the
logs and results folders mounted.

```shell
# Windows logs use rules/rules_windows_merged.json by default
python3 zircolite.py --events sysmon.evtx

# Linux logs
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

A run reads one log format: scan each format separately, and check the **Files** count in the
summary. More [sample logs](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) are available.

> [!IMPORTANT]
> The default rulesets can contain noisy or slow rules.
> [Select rules for your environment](docs/Usage.md#why-you-should-build-your-own-rulesets).
> Run `python3 zircolite.py -U` to update the bundled rulesets.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pics/how-it-works-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/pics/how-it-works-light.svg">
  <img alt="How Zircolite works: logs are flattened into rows of an SQLite table, Sigma rules become SQL queries, and matching rows become detections" src="docs/pics/how-it-works-light.svg">
</picture>

## Zircolite Viewer

`--package` writes one zip with every event of the run and its detections. Extract it and open
`index.html` to search the events, follow detections, logons and process trees, or query it all in
SQL, offline. A package holds everything the logs do, so share it with the same care. See
[Zircolite Viewer](docs/Viewer.md).

![A tour of the Zircolite Viewer, from the Overview through detections, events, timeline, ATT&CK matrix, logons and process tree to the SQL console](docs/pics/viewer-tour.webp)

## Benchmark

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pics/benchmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/pics/benchmark-light.svg">
  <img alt="Median wall time in seconds on an 18-core M5 Pro, on one and eleven channels: Zircolite 1.4 and 5.2, its 4.11.0 release 1.5 and 6.5, RSigma main 2.8 and 15.6, its release 24.7 and 164.1, Hayabusa 4.6.0 9.6 and 33.4, 4.5.2 10.5 and 50.3, Chainsaw 2.18.3 19.0 and 79.0, 2.18.1 20.7 and 77.9." src="docs/pics/benchmark-light.svg">
</picture>

Zircolite finished both scans fastest and used the most memory; RSigma on `main` came second, and
[its release](docs/Benchmark.md#two-versions-of-rsigma) used the least memory.
[CPU time, memory, detections and method](docs/Benchmark.md).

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
- The **rules** keep the licence of their source: the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md) for SigmaHQ, and the DRL 1.1, GPL 3.0, Apache 2.0, MIT or CC0 1.0 for the [community sources](https://github.com/wagga40/Zircolite-Rules-v2/blob/main/docs/sources.md). The texts are in [`rules/licenses/`](rules/licenses/).
- EVTX parsing uses [`evtx`](https://github.com/omerbenamram/pyevtx-rs), under MIT or Apache 2.0. Release packages credit every bundled library and ruleset in `THIRD_PARTY_LICENSES`.
