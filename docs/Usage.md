# Usage

## Requirements and installation

Zircolite runs on Linux, macOS and Windows. Pick one way to run it:

| Route | Needs | Start with |
|-------|-------|------------|
| [Standalone binary](#standalone-binaries) | Nothing | Unzip, then run `./Zircolite` |
| [Docker](#docker) | Docker | `docker pull wagga40/zircolite` |
| [From source](#from-source) | Python 3.12 to 3.14 and, ideally, a C compiler | `pdm install` or `uv sync` |

The examples in this documentation run `python3 zircolite.py`. With a binary, use the path
to the executable instead.

### Standalone binaries

Each [GitHub release](https://github.com/wagga40/Zircolite/releases) publishes one zip per
platform. It carries its own Python, every dependency, the compiled flattening kernel and
the pySigma pipelines `sysmon`, `windows-logsources` and `windows-audit`.

| Target | Archive | Minimum platform |
|--------|---------|------------------|
| `linux-x64` | `Zircolite-<version>-linux-x64.zip` | glibc 2.28: RHEL 8, Debian 10, Ubuntu 20.04 |
| `linux-arm64` | `Zircolite-<version>-linux-arm64.zip` | glibc 2.28 |
| `macos-arm64` | `Zircolite-<version>-macos-arm64.zip` | macOS 15, Apple silicon |
| `windows-x64` | `Zircolite-<version>-windows-x64.zip` | Windows 10 |
| `windows-arm64` | `Zircolite-<version>-windows-arm64.zip` | Windows 10, ARM64 |

There is no binary for Intel Macs or for musl-based distributions such as Alpine: use
Docker or a source install there.

Extract the zip with `unzip` or Archive Utility, which keep the executable bit and the
symlinks a macOS build needs. After a tool that drops them, run `chmod +x Zircolite` on
Linux, or extract again on macOS:

```
Zircolite-<version>-<target>/
├── Zircolite                         Zircolite.exe on Windows
├── _internal/                        Python, the libraries, built-in copies of the directories below
├── config/  rules/  templates/  gui/viewer/     editable; they override the built-in copies
└── docs/  pics/  README.md  LICENSE  THIRD_PARTY_LICENSES
```

> [!IMPORTANT]
> Keep the directory whole: the executable cannot run without `_internal/`.

```shell
unzip -q Zircolite-<version>-linux-x64.zip -d ~/tools
~/tools/Zircolite-<version>-linux-x64/Zircolite --events /cases/host1/
```

- **Run it from anywhere.** Relative paths to shipped files (`rules/…`, `templates/…`,
  `config/…`) resolve against the working directory first, then against the package. When
  a default you did not name — the `-c` config, the default ruleset, or the template behind
  `--timesketch` or `--navigator-output` — comes from the working directory, Zircolite warns:
  a copy inside a directory you received would otherwise change mappings, rules or output
  silently. Naming the file yourself silences the warning.
- **macOS.** The binaries are not signed. Clear the quarantine flag from the whole extracted
  directory before the first run: `xattr -dr com.apple.quarantine Zircolite-<version>-macos-arm64`.
- **Updating rules.** `-U` writes to the `rules/` beside the executable, or to `./rules`,
  with a warning, when that directory is read-only. It never writes into `_internal/`.
- **Pipelines.** A binary applies only the pipelines it was built with (`-pl` lists them).

Each release publishes `SHA256SUMS` and a build provenance attestation for every archive.
`gh attestation verify` needs the [GitHub CLI](https://cli.github.com/):

```shell
sha256sum --check --ignore-missing SHA256SUMS         # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS     # macOS
Get-FileHash Zircolite-<version>-windows-x64.zip      # Windows: compare with SHA256SUMS
gh attestation verify Zircolite-<version>-<target>.zip --repo wagga40/Zircolite
```

### Docker

The [wagga40/zircolite](https://hub.docker.com/r/wagga40/zircolite) image carries every
dependency and the rulesets `-U` installed when it was built. It is not rebuilt for every
ruleset update. Mount the logs read-only and a results folder writable, using absolute
host paths:

```shell
docker run --rm --tty \
    -v <logs folder>:/case/input:ro \
    -v <results folder>:/case/output \
    wagga40/zircolite:latest \
    --events /case/input \
    -o /case/output/detected_events.json
```

- Put your own rules in a mounted directory: `--ruleset /case/input/my_rules.yml`.
- Every bundled rule is [analysed](Internals.md#rule-execution) when the image is built, so
  a run starts without that step (about 2 seconds with the default ruleset), whichever
  bundled rulesets and rule filters it uses. What a run analyses itself, such as your own
  rules, goes with the container; a named volume keeps it:
  `-v zircolite-cache:/opt/zircolite/cache`.
- Outputs that go to the working directory by default, such as `--package`, `--timeline`
  or `--keepflat`, disappear with the container: name a place under `/case/output`, as in
  `--package-dir /case/output` or `--timeline /case/output/timeline.csv`.
- The image runs as an unprivileged user. Docker Desktop and OrbStack on macOS remap the
  mounts, so that works as is. On a Linux host, run as yourself and put the log file beside
  the results: add `--user "$(id -u):$(id -g)"` and `-l /case/output/zircolite.log`.
- Build the image yourself with `docker build . -t <name>` or `task docker-build`.

### From source

Clone the repository, then install with the tool you already use. `pyproject.toml`
declares the dependencies and `pdm.lock` is the tracked lock file.

| Tool | Install | Run |
|------|---------|-----|
| [PDM](https://pdm-project.org/latest/) | `pdm install` | `pdm run python3 zircolite.py …` |
| [uv](https://docs.astral.sh/uv/) | `uv sync` | `uv run python3 zircolite.py …` |
| [Poetry](https://python-poetry.org/) 2.2+ | `poetry install` | `poetry run python3 zircolite.py …` |

```shell
git clone https://github.com/wagga40/Zircolite.git
cd Zircolite
pdm install
pdm run python3 zircolite.py --events sample.evtx
```

Each tool manages its own virtual environment: activate it, or prefix commands as in the
table. Each installs the `dev` group (tests, linters, PyInstaller); `pdm install --prod`,
`uv sync --no-dev` or `poetry install --without dev` leave it out. Once the environment is active, `python3 -m zircolite`
works from any directory.

> [!WARNING]
> Python 3.15 and free-threaded builds such as `python3.14t` are not supported yet: duckdb
> and google-re2 have no wheels for them, and building them from source stalls or fails.
> PDM and uv may pick one on their own, so name the interpreter:
>
> ```shell
> pdm use -f 3.14 && pdm install       # pdm python install 3.14 adds one if needed
> uv sync --python 3.14+gil            # +gil excludes 3.14t; uv downloads 3.14 if needed
> ```
>
> Python 3.11 is no longer supported. duckdb 2 publishes no wheels for it, so an install
> would compile DuckDB from source, which needs a C++ toolchain and takes 15 to 50 minutes.
> PDM, uv and Poetry now refuse 3.11 outright. Use Python 3.12 to 3.14, a
> [binary](#standalone-binaries) or [Docker](#docker).

Windows ARM64 has no `evtx` package on PyPI; see
[Internals → Windows ARM64](Internals.md#windows-arm64), or use a binary.

<a id="the-c-compiler-is-a-prerequisite-not-an-option"></a>

#### C compiler for native acceleration

Installing compiles the flattening kernel with Cython, which flattens events more than
twice as fast as the Python kernel. Without a compiler, installation warns and continues
with Python, which runs the same code. Install the toolchain first:

| Platform | Prerequisite |
|----------|--------------|
| Debian, Ubuntu | `apt install build-essential python3-dev` |
| RHEL, Fedora, Rocky | `dnf install gcc python3-devel` |
| Alpine | `apk add build-base python3-dev` |
| macOS | `xcode-select --install` |
| Windows | [Build Tools for Visual Studio](https://visualstudio.microsoft.com/visual-cpp-build-tools/), "Desktop development with C++" |

- The **Summary** panel shows the kernel used by the scan (`auto → cython` or
  `auto → python`, with the reason). `--flatten-backend cython` refuses to run without it.
- `ZIRCOLITE_REQUIRE_NATIVE=1` makes the install fail instead of falling back. CI, the
  Docker image and the release builds set it.
- Reinstall after editing `zircolite/flatten_kernel.py`: a kernel built from an older copy
  is detected and ignored.

## Basic usage

```shell
python3 zircolite.py --events <logs> --ruleset <ruleset>
```

- `--events` (`-e`, also spelled `--evtx`) takes a file or a directory. The format is
  detected: EVTX, XML, JSON lines, JSON array, CSV, Auditd, Sysmon for Linux and EVTXtract,
  plain or [compressed](#compressed-and-archived-logs).
- `--ruleset` (`-r`) takes a Zircolite ruleset (JSON) or native Sigma rules (a YAML file or
  a directory). Repeat it to use several. Without it, Zircolite uses
  `rules/rules_windows_merged.json`.

```shell
python3 zircolite.py --events sample.evtx \
    --ruleset rules/rules_windows_merged.json --ruleset schtasks.yml
```

![A Zircolite run: command, detection table and summary panel](pics/zircolite-run.svg)

The terminal shows a detection table and a summary. Detections go to
`detected_events.json` and the log to `zircolite.log`, both in the working directory. `-o`
names the output file, `--csv` writes CSV instead (`detected_events.csv`), and `--nolog`
writes neither file. Each
detection names the rule, the SQL it ran and the events it matched, with all their fields:

```json
[
  {
    "title": "File Download Via Bitsadmin - Sysmon",
    "id": "d059842b-6b9d-4ed1-b5c3-5b89143c6ede",
    "description": "Detects usage of bitsadmin downloading a file",
    "sigmafile": "rules/windows/process_creation/proc_creation_win_bitsadmin_download.yml",
    "sigma": ["SELECT * FROM logs WHERE Channel='Microsoft-Windows-Sysmon/Operational' AND …"],
    "rule_level": "medium",
    "tags": ["attack.execution", "attack.t1197", "attack.t1105", "…"],
    "count": 1,
    "matches": [
      {
        "SystemTime": "2025-12-10T04:33:20.562782Z",
        "Computer": "swachchhanda",
        "Image": "C:\\Windows\\System32\\bitsadmin.exe",
        "CommandLine": "bitsadmin  /transfer n https://www.atomicredteam.io/… hello.html",
        "OriginalLogfile": "sample_bitsadmin.evtx",
        "…": "…"
      }
    ]
  }
]
```

Given a directory, Zircolite reads every file with the format's
[extensions](#input-formats-1), plain or compressed, including subdirectories. `--fileext`,
`--file-pattern`, `--no-recursion`, `--select` and `--avoid` narrow that down — see [Advanced → Filtering](Advanced.md#filtering).

### Interrupting a run

`Ctrl+C` finishes the work in flight, removes temporary files, closes the database and exits
`130`. A second `Ctrl+C` quits at once, and the output file may be incomplete.

<a id="rulesets--rules"></a>

## Rulesets and rules

A Zircolite ruleset is one JSON file of Sigma rules already converted to SQL. `rules/`
ships ready-made ones, as do the release archives and the Docker image;
[Zircolite-Rules-v2](https://github.com/wagga40/Zircolite-Rules-v2) publishes updates.

| Ruleset | Use it for |
|---------|------------|
| `rules_windows_merged.json` | Sysmon and the generic Windows channels. The default |
| `rules_windows_sysmon.json` | Sysmon only |
| `rules_windows_generic.json` | Windows logs without Sysmon (Security, System, …) |
| `rules_linux.json` | Auditd and Sysmon for Linux |
| `rules_windows_all.json` | SigmaHQ and every community source combined, without duplicates |
| `rules_<source>_*.json` | One [community source](https://github.com/wagga40/Zircolite-Rules-v2/blob/main/docs/sources.md) |
| `experimental/*.json` | [Correlation rules](#sigma-correlation-rules) |

Rulesets carry every level; `--min-level medium` (or `high`, …) loads only the rules at
that level and above, and [`--rule-status` and the tag options](Advanced.md#rule-selection)
narrow them further. Every file keeps its source's licence, with the texts in
`rules/licenses/` and `THIRD_PARTY_LICENSES`. The rules repository lists the
[sources and their licences](https://github.com/wagga40/Zircolite-Rules-v2/blob/main/docs/sources.md) and documents
[how each ruleset is built](https://github.com/wagga40/Zircolite-Rules-v2/blob/main/docs/rulesets.md).

**Updating.** `python3 zircolite.py -U` (or `task update-rules`) refreshes `rules/`.
Every download is checked against the rules repository's release manifest first: a
mismatch leaves `rules/` untouched and exits `1`. A source that failed to rebuild upstream
keeps its last published rulesets, reported as stale with their age and error.

A JSON ruleset is an array of rules, each with its `title`, `level`, `tags` and the SQL it
runs (`rule`). Rulesets from pySigma's SQLite backend 2 add `schema_version: 2`, the fields
each rule reads (`required_fields`) and, for a correlation, its `correlation_plan`. Rules
that need [keyword search](#keyword-search) carry `schema_version: 3` and a `fulltext`
requirement. A ruleset of a newer schema is refused rather than run.

### Native Sigma rules

Pass YAML rules directly; Zircolite converts them with
[pySigma](https://github.com/SigmaHQ/pySigma):

```shell
python3 zircolite.py --events sample.evtx -r schtasks.yml
python3 zircolite.py --events sample.evtx -r ./sigma/rules/windows/process_creation
```

Conversion prints one line per path, such as
`Converted 245 rules (3 invalid skipped, 2 failed)`. A file that fails is named, and
the rest of its directory still converts. `-sr`/`--save-ruleset` saves the converted
ruleset as JSON.

### Pipelines

pySigma pipelines adapt rules to a log source, for instance by adding `EventID=1` to Sysmon
process-creation rules, so pick the ones that match your logs. None applies by default;
`sysmon`, `windows-logsources` and `windows-audit` ship with Zircolite.

```shell
python3 zircolite.py -pl
python3 zircolite.py --events sample.evtx -r schtasks.yml -p sysmon -p windows-logsources
```

Every pipeline applies to the whole conversion, not to one ruleset. Pipelines run in order of
their priority (`sysmon` before `windows-logsources`, whichever you name first), and those
of equal priority in the order given: name `windows-audit` before `windows-logsources`. An
unknown name exits `2` before any rule is converted. Add others with `pdm add pysigma-pipeline-<name>` (or
`uv add`).

### Sigma correlation rules

Zircolite runs [Sigma correlation rules](https://sigmahq.io/docs/meta/correlations.html):
`event_count`, `value_count`, `value_sum`, `value_avg`, `value_median`, `value_percentile`,
`temporal` and `temporal_ordered`, extended conditions such as `a and not b`, field aliases,
and correlations of correlations. They need SQLite 3.38 or newer.

- **Compiled:** run one of the rulesets `-U` installs with `-r rules/experimental/<file>.json`.
- **Native Sigma:** pass the YAML. All the YAML paths of a run form one collection, so a
  correlation can refer to a rule defined in another file:

  ```shell
  python3 zircolite.py --events logs/ -r my_correlations/ -r ./sigma/rules/windows/process_creation -p sysmon -p windows-logsources
  ```

  A rule that only feeds a correlation is not reported on its own unless it says
  `generate: true`. A correlation naming a rule no path defines is reported and skipped.

A correlation match is an **alert**, not an event. Each alert carries its group keys,
window, metric and the evidence events behind it:

```json
{
  "title": "Many cmd.exe on one host",
  "result_type": "correlation",
  "count": 2,
  "alert_count": 2,
  "event_count": 6,
  "diagnostics": {"invalid_timestamp": 0, "missing_group_key": 0},
  "matches": [
    {
      "alert_id": "sigma_alert_83a6d54d5c8f54f4:1",
      "group_keys": {"Computer": "iewin7"},
      "window_start": 1556655912.45,
      "window_end": 1556656512.45,
      "metric_name": "event_count",
      "metric_value": 5,
      "event_ids": ["0:118", "0:121", "0:130", "0:131", "0:140"],
      "evidence": [{"event_id": "0:118", "event": {"Computer": "IEWIN7", "Image": "C:\\Windows\\System32\\cmd.exe"}}],
      "SystemTime": "2019-04-30T20:35:12.450Z"
    }
  ]
}
```

- **Counts.** `count` and `alert_count` count alerts, `event_count` the distinct events
  behind them. `--limit` counts alerts.
- **Time.** The time field holds the moment the alert occurred, so timelines place it like
  an event. Times inside the alert are Unix seconds. String group keys are lower-cased; the
  evidence keeps the original.
- **Windows.** A condition without a negation looks back over `[t - timespan, t]` from
  each event time, both ends included, and every qualifying moment is its own alert; events
  sharing a time share one window. Ordered stages need strictly increasing timestamps. An
  absence condition (`a and not b`) looks ahead over `[t, t + timespan]` and decides once
  that deadline has passed. The input ends at its latest readable timestamp: a deadline
  beyond it is counted as `incomplete_window`, even when `b` already arrived, and is never
  an alert.

  ![Failed logons per user: a 5-minute window looks back from each event and each moment with 3 or more is its own alert. A logon with no logoff alerts at its deadline, and a window still open at the end of input is reported as incomplete_window.](pics/correlation-windows.svg)

- **Timestamps.** The time field must hold ISO 8601 text, as EVTX, XML, Sysmon for Linux
  and Auditd events do. For Unix time, convert the YAML with `--timestamp-format unix`,
  `unix_ms` or `unix_us`; a compiled ruleset keeps what it was converted with, and those
  `-U` installs expect `SystemTime` in ISO 8601. Events whose time cannot be read, or that
  lack a group-by field, are counted in `diagnostics`, and a warning at the end of the run
  names the rule. An empty value is a value: events whose group-by field is empty form a
  group of their own, and `value_count` counts an empty value once.
- **One database.** A correlation sees the events of its own database, so several input
  files [force the unified layout](Advanced.md#automatic-processing-optimization). Several
  `--db-input` databases are always analysed apart. The
  [event filter](Advanced.md#early-event-filtering) is off while a correlation is loaded.
- **Cost.** A correlation builds indexed temporary tables from the whole events table, and
  an event inside many windows appears in each of their alerts. `--limit` discards a noisy
  rule's alerts, not the work. `--working-db disk` keeps large inputs out of memory.
- **Output.** CSV and the Elasticsearch, Zinc and Timesketch templates write `group_keys`,
  `event_ids` and `evidence` as JSON text; Splunk, NDJSON and SARIF keep them nested.

### Keyword search

A Sigma detection can look for a word without naming a field:

```yaml
detection:
  keywords:
    - 'event::clear'
  condition: keywords
```

When a loaded rule needs this, Zircolite keeps each event's original values in a private
`_sigma_fulltext` column, one value per line, read before field mappings, exclusions,
transforms and flattening. A word in an excluded or transformed value still matches. The
column never reaches any output, and `--auto-index` skips it.

- **When.** Only while a loaded ruleset has keyword rules. The shipped rulesets have none;
  they come from Sigma YAML passed to `-r`, or from a ruleset converted with keyword support.
- **Cost.** The column repeats every value of every event, so ingestion takes longer and the
  database grows (see [Internals](Internals.md#keyword-search-text)).
- **Saved databases.** A database saved with `--dbfile` keeps the text and can be reused with
  `--db-input`. One saved without it cannot serve keyword rules: they are reported as rule
  errors while every other rule runs. Re-ingest the events to use them.
- **Reserved name.** A source field, mapping or alias named `_sigma_fulltext` stops the run
  while capture is on.

### Why you should build your own rulesets

The default rulesets convert SigmaHQ's `rules/windows` and `rules/linux` without
filtering for your environment, so some rules will be noisy or slow on your data. Review
the detections, find slow rules with [`--profile-rules`](#rule-performance-profiling),
skip rules with `--rulefilter`, or convert only what fits your log sources with
[sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```shell
uv tool install sigma-cli --with pysigma-backend-sqlite --with pysigma-pipeline-sysmon --with pysigma-pipeline-windows
git clone https://github.com/SigmaHQ/sigma.git && cd sigma

sigma convert -t sqlite -f zircolite -p sysmon -p windows-logsources rules/windows/ -s -o rules.json         # Sysmon
sigma convert -t sqlite -f zircolite -p windows-audit -p windows-logsources rules/windows/ -s -o rules.json   # without Sysmon
```

`-f zircolite` selects Zircolite's format, `-p` names a pipeline and `-s` skips rules that
fail. For correlation rules, add `-O timestamp_field=SystemTime -O event_id_field=row_id`
(and `-O timestamp_format=unix` for Unix time). Converting with `-r` does this for you.

### Rule testing

`--test-rules` checks a ruleset against test events, without any logs — for regression
tests after changing rules or field mappings, and for CI:

```shell
python3 zircolite.py --ruleset rules/rules_windows_merged.json --test-rules rule_tests.json
```

The file is a JSON array with one entry per rule, matched by `title` or `id`. Events are
flat objects keyed by column names, after field mappings:

```json
[
  {
    "title": "Detect PowerShell",
    "id": "ps-001",
    "true_positive": [{ "CommandLine": "powershell.exe -c Get-Process", "EventID": "4688" }],
    "true_negative": [{ "CommandLine": "notepad.exe document.txt", "EventID": "4688" }]
  }
]
```

`true_positive` events must trigger the rule, `true_negative` events must not. Zircolite
prints a results table and exits `0` when every case passes, `1` otherwise or when a case
names no rule in the ruleset. Rules without a test case are listed and skipped. Test events
are typed as in a real run, so numeric comparisons behave the same.

## Input formats

### Automatic log type detection

Zircolite detects the format and the timestamp field, so format flags are rarely needed.
It reads the file's magic bytes, then its structure in a 64 KB sample, then its extension,
and reports what it found with a confidence level:

```
Auto-detected log type: sysmon_windows (json) - confidence: high
Auto-detected timestamp field: UtcTime
```

| Log source | Recognised by | Timestamp field |
|------------|---------------|-----------------|
| Windows EVTX (binary) | Magic bytes `ElfFile\x00` | `SystemTime` |
| Windows EVTX JSON | Nested `Event.System` with `Channel`/`EventID` | `SystemTime` |
| Windows EVTX XML | The Microsoft Event namespace, or `<Event>` tags without it | `SystemTime` |
| Sysmon (Windows) | Channel `Microsoft-Windows-Sysmon/Operational` | `UtcTime` |
| Sysmon for Linux | Syslog header with embedded `<Event>` XML | `UtcTime` |
| Auditd | `type=XXXX msg=audit(...)`, or a JSON `type` field with an auditd value | `timestamp` |
| ECS / Elastic | `@timestamp` or `event.module` | `@timestamp` |
| EVTXtract output | "Found at offset", "Record number" | `SystemTime` |
| Saved database | SQLite magic bytes | — |
| CSV | `Channel`/`EventID` headers, or a known timestamp column | Detected |
| Other JSON, JSON lines or XML | Field scan with a regex fallback | Detected |

Compressed and archived files are opened first, and their content is detected. For a
directory, Zircolite looks for `.evtx` files and, finding none, samples the directory and
rescans with the detected extension; `--fileext` and `--file-pattern` always win. A format
flag (`--json-input`, `--xml-input`, …) skips detection.

### Timestamp detection

The timestamp field is the first of: a known name (`timestamp_detection.detection_fields`
in `config/config.yaml`: `SystemTime`, `UtcTime`, `TimeCreated`, `@timestamp`, `timestamp`,
…), the best-scoring field by name and value, or a field whose whole value matches a
timestamp pattern. A date inside free text does not count.

A detected name goes through `mappings` (`mappings: {timestamp: SystemTime}` makes it use
the `SystemTime` column); without a mapping, non-alphanumeric characters are dropped, so
`@timestamp` becomes `timestamp`. To choose it yourself, give `--timefield` the column name
**after field mappings**:

```shell
python3 zircolite.py --events logs/ --json-input --timefield timestamp
```

### EVTX

Parsing is lenient by default: on a parse error Zircolite keeps the recovered events, warns
and moves on. `--strict` stops at the first error with exit code `1`, and processes files
one at a time. Either way, a file read only in part is named on the console.

### XML

Text files of XML events: one `<Event>` per line, a wrapping `<Events>` element, or events
back to back as `evtx_dump`, `wevtutil qe <log> /f:xml` and
`Get-WinEvent | ForEach-Object { $_.ToXml() }` write them, UTF-16 included.

```shell
python3 zircolite.py --events Microsoft-Windows-SysmonOperational.xml --xml-input
./evtx_dump -o xml <EVTX_FILE> -f <OUTPUT_XML_FILE> --no-indent --dont-show-record-number   # making one
```

Characters XML does not allow, which some exports copy from the event data, are dropped with
a warning, and the file counts as read in part. EVTXtract output is read the same way.

### EVTXtract

[EVTXtract](https://github.com/williballenthin/EVTXtract) recovers EVTX records from raw
data such as unallocated space or memory images. Read its output with `--evtxtract-input`.

### Auditd

Auditd logs (`--auditd-input`) are detected automatically, and their timestamps are rendered
in UTC. In the default `ENRICHED` format, auditd appends interpreted fields named in upper
case (`syscall=59` … `SYSCALL=execve EUID="www-data"`). Field names are case-insensitive,
so the two spellings share a column:

| Field | Column holds | Other value kept as |
|-------|--------------|---------------------|
| `SYSCALL`, `ARCH` | the interpreted name (`execve`, `x86_64`) | `syscallRaw`, `archRaw` (`59`, `c000003e`) |
| any other (`UID`, `AUID`, `EUID`, …) | the raw value (`33`) | `EUIDEnriched`, `AUIDEnriched`, … (`www-data`) |

That is how Sigma rules use them (`SYSCALL: execve`, `euid: 33`). Logs in the `RAW` format
carry no interpreted fields, so their `syscall` stays numeric.

### Sysmon for Linux

One XML event per line in a text log, read with `--sysmon-linux-input`. The encoding is
ISO-8859-1 unless `-LE`/`--logs-encoding` says otherwise.

### JSON lines and JSON arrays

`--json-input` reads one event per line, as NXLog and most exporters write them.
`--json-array-input` reads one large array.

### CSV

Field names go on the first line, and the delimiter (comma, semicolon, tab or pipe) is
detected. Read CSV with `--csv-input`, and add `-LE` for files that are not UTF-8. `--csv`
is the *output* option.

An empty cell is an absent field, so `Field: null` matches it and `Field: ''` does not.

### Compressed and archived logs

| Suffix | Notes |
|--------|-------|
| `.gz`, `.bz2` | Inner format from the name, such as `logs.json.gz` |
| `.zip` | One file inside. Encrypted archives must use ZipCrypto: Python cannot read WinZip AES, so repack those as `.7z` |
| `.7z` | One file inside. Uses `py7zr` |

```shell
python3 zircolite.py --events logs.json.gz
python3 zircolite.py --events export.json.7z --ask-archive-password
```

The password of an encrypted archive comes from `--ask-archive-password` (a prompt that
does not echo) or `--archive-password`, otherwise from the `ZIRCOLITE_ARCHIVE_PASSWORD`
environment variable, which suits unattended runs. Without a password, detection falls back
to the outer name (`data.json.7z` → JSON); a wrong or missing one is reported, never
guessed at.

> [!WARNING]
> Avoid `--archive-password` on shared hosts: other local users can read a running
> process's command line.

### SQLite database files

Events are loaded into SQLite, in memory by default or in temporary files with
`--working-db disk`. `--dbfile` saves that database; re-running against it with
`--db-input` skips parsing and flattening:

```shell
python3 zircolite.py --events logs/ --unified-db --dbfile output.db
python3 zircolite.py --events output.db --db-input
```

- A unified run (`--unified-db`, or auto mode or correlation rules choosing it) writes one
  database at exactly that path.
- Otherwise each input gets its own, named after it even when there is only one:
  `--dbfile save.db` over `a.json` and `b.json` writes `save_a.json.db` and
  `save_b.json.db`, and inputs sharing a name get numbered. Several files then need
  `--no-parallel`, since parallel workers cannot share a file. Every name is checked before
  processing starts. Point `--db-input` at the directory to run the rules over all of them.
- A database that cannot be read, or has no `logs` table, is skipped and the run is marked
  partial. If none can be analysed, the run exits `1`.

#### Database indexes

Zircolite indexes `EventID`, and `(Channel, EventID)` together when both exist
(`idx_eventid`, `idx_channel_eventid`); a dataset with only `Channel` gets `idx_channel`.
Indexes are named `idx_<column>`.

```shell
python3 zircolite.py --events logs/ --add-index Computer SystemTime     # add
python3 zircolite.py --events logs/ --remove-index idx_channel_eventid  # drop by name
python3 zircolite.py --events logs/ --auto-index 8                      # let Zircolite choose
```

`--auto-index N` indexes the N columns (5 when the flag is bare) that the most rules filter
on, skipping columns already indexed, removed, or absent from the data. It combines with
`--add-index`.

## Output

### Terminal

Run `python3 zircolite.py --help` for three commands that use the repository's sample
data. The full option reference follows the examples.

During a scan, a live line shows the current file, phase and progress. The percentage
appears when the total is known. In parallel mode, overall progress sits above one row
per busy worker. A redirected stream receives the results and log messages. With
`--timeline -`, the terminal UI goes to stderr and stdout carries JSONL.

The detection table orders rules by severity and match count. On terminals up to 80
columns wide, ATT&CK technique IDs appear beneath the rule title when available.

**Summary** shows file and event counts, elapsed time, stage timings, filters, throughput
and sampled peak memory. **Detections** groups match counts by severity. **Coverage**
counts the distinct rules that matched, even when a rule fired in several files.
**Matched** distinguishes event matches from correlation alerts.

For example, the detection rows for the bundled EVTX sample read:

```text
◎ Detections        1 MED
◫ Coverage         1/4,529 rules matched (<0.1%)  ░░░░░░░░░░░░░░░░
∑ Matched          1 event match across 1 rule
↳ Detections file  detected_events.json
```

Partial scans identify rule evaluation failures. A completed scan with zero matches
says **No detections**. An all-events timeline with an empty rule selection says
**No rules evaluated**. Output paths, timeline details and ATT&CK coverage appear when applicable.

Use `-q` to keep the full summary, warnings and errors while hiding routine progress.
Use `--performance-json FILE` to save performance measurements.

### CSV detection output

`--csv` writes one flat table: the event fields plus `rule_title`, `rule_description`,
`rule_level` and `rule_count`, without `row_id`. Correlation alerts add their own columns,
with nested values as JSON text. `--csv` accepts a single ruleset.

- Fields that differ only by case (Sysmon's `ProcessId`, the Windows Filtering Platform's
  `ProcessID`) get one column each, and each row fills the one its event used.
- Newlines inside a value become spaces, and a value starting with `=`, `+`, `-`, `@` or a
  tab gets a leading `'`, so it cannot run as a spreadsheet formula. Use JSON for exact
  values.
- With several files, rows wait until every column is known, because the header must cover
  them all.

### Timeline

`--timeline` writes one chronological row per ingested event, including events with zero rule matches. Each correlation alert gets its own row. To keep the previous one-row-per-detection export or its CSV schema, use `--timeline-scope detections` (YAML `output.timeline_scope: detections`).

```shell
python3 zircolite.py -e logs/ --timeline                    # timeline.csv
python3 zircolite.py -e logs/ --timeline case.jsonl --timeline-profile full
python3 zircolite.py -e logs/ --timeline detections.csv --timeline-scope detections
python3 zircolite.py -e logs/ --timeline - | jq 'select(.Level == "high")'
```

#### All-events timeline

The default scope, `all`, includes each successfully ingested record, even from a channel outside the selected rules. File selection and ingestion time bounds still apply; with `--after` or `--before`, large EVTX files are read whole rather than in [slices](Internals.md#slices-of-large-evtx-files), so event references do not depend on how the run was split. For a saved database, the timeline covers the rows already in its `logs` table. Two collected copies of the same record each get a row and a source reference, including copies with identical filenames in different directories.

| Column | How to read it |
|--------|----------------|
| `RowType` | Filter to `event` to count physical source records. A `correlation` row records a rule alert at the time it fired. |
| `EventTitle`, `Details` | The kind of activity and its relevant fields. For example, a PowerShell script-block record shows its script text even with zero detections. A custom layout can set its own `title`; other events use the available provider, channel, ID or type. |
| `MatchCount`, `Level` | The number of distinct direct rule matches reported for an event, and the highest severity among them. Zero means no direct match was reported under the selected rules and limits. An informational match counts as one. |
| `RuleTitle`, `RuleID`, `Matches` | The matching rules, highest severity first. JSONL includes structured rule metadata in `Matches`. |
| `SourceFile`, `OriginalLogfile`, `EventRef` | In standard and full profiles, these identify the input, the recorded filename when available, and the event within this export. For database input, `SourceFile` identifies the database. A correlation takes the file of its first resolved evidence; in a unified run over several files, one with no resolved evidence leaves `SourceFile` empty. |
| `EvidenceRefs`, `EventCount`, `GroupKeys`, `WindowStart`, `WindowEnd` | In standard and full profiles, a correlation gives the contributing event references in evidence order, the number of supporting events, the group and the rule window. Evidence membership is independent of an event's direct match count. |

For example, to investigate a PowerShell detection, find its host and timestamp in the CSV, filter to that host, then read the nearby `event` rows in time order. Leave zero-match rows visible to see surrounding logons, process starts and script blocks. Use `--timeline-profile full` with JSONL when you need every populated flattened field. Records with missing or malformed times appear last. The console reports event, match and correlation counts so they can be reconciled separately.

To import all events into Timesketch, map the native CSV headers during import. For the separate detection feed, use the shipped template. [Timesketch import instructions](Advanced.md#importing-a-zircolite-timeline-into-timesketch)

#### Detection timeline

![A live Security.evtx and its shadow copy each give detection rows; each part sorts its rows, the main process merges them in time order and drops the rows that repeat a record for the same rule; --timezone changes only how the timestamps are written](pics/timeline-merge.svg)

- **Format.** The name decides: CSV for `.csv`, JSON lines for `.jsonl` and `.ndjson`. With
  `-`, JSON lines go to stdout and everything else Zircolite prints goes to stderr. The CSV
  uses commas and defuses formulas as the [CSV detection output](#csv-detection-output)
  does; JSON lines keep each value's type. A missing value is `-` in the CSV, `null` in
  JSON.
- **Order.** Rows follow the `--timefield` value, written as ISO 8601 with microseconds and
  an offset (`2024-05-01T10:00:08.123456+00:00`). At one instant they follow the loaded
  ruleset, which puts the most severe rule first. A value that is not a time is written as
  it is, and its rows come last. A correlation alert is one row, at the time it occurred.
  The CSV comes out byte for byte the same in every database layout. In JSON lines a value
  keeps the type its database column gave it, so a number can be written as text in one
  layout and not in another ([Typing and collation](Internals.md#typing-and-collation)).
- **Duplicates.** A log collected twice, such as a backup next to the live log or a volume
  shadow copy, would list each detection twice. A row repeating a Windows record for the
  same rule (same computer, channel, record ID and time) is dropped, whichever file it came
  from; two rules matching one record stay two rows. An event
  without a record ID is a copy only when it comes from a file of another name, since one
  log can hold identical lines; the file holding it most often keeps its rows. The summary
  counts the rows dropped, and `--keep-duplicates` keeps them.
- **Time zone.** Timestamps are in UTC unless `--timezone` names another zone: `local`, the
  machine's own; an offset such as `+05:30`; or a name such as `Europe/Paris`, whose offset
  follows daylight saving at each instant. Only the text changes, never the order. Names
  come from the system's time zone database, or on Windows, which has none, from the
  `tzdata` package that installs and binaries carry.
- **With other options.** `-n` does not stop the timeline. `--limit` drops a rule's results
  before the timeline sees them, per database as always. After `Ctrl+C` the timeline holds
  the rows found so far.

| Profile | Columns |
|---------|---------|
| `minimal` | `Timestamp`, `Computer`, `Channel`, `EventID`, `Level`, `RuleTitle`, `Details` |
| `standard` (default) | `minimal`, plus `RecordID`, `ExtraFields`, `RuleID`, `Tactics`, `Techniques`, `SourceFile` |
| `full` | `standard` with `AllFields`, every field of the event, instead of `ExtraFields` |

`Details` sums the event up as `Name: value ¦ Name: value`: the fields that say what
happened, with what some values mean (`LogonType: 3 (Network)`), and `ExtraFields` holds
the rest ([how they are chosen](Advanced.md#timeline-details-and-value-maps)). `Tactics` and
`Techniques` come from the rule's ATT&CK tags; `SourceFile` is the name of the log file. A
correlation alert's `Details` gives its event count, its group and its metric.

`config/timeline.yaml` holds the profiles, the fields `Computer`, `Channel`, `EventID` and
`RecordID` read from (auditd's `type` stands in for `EventID`), and the `Details` settings.
To change them or add a profile, point `--timeline-config` at a copy. A profile can also show
any event field as a column of its own, named `%Field%`.

### Rule performance profiling

`--profile-rules` times every rule and prints the 20 slowest, highlighting those over 100 ms
and 500 ms. Files are processed one at a time while profiling, so that the timings compare.
Skip what is too slow with `--rulefilter`.

### Templates, the Viewer and saved data

- `--template` reshapes detections for Splunk, Elastic, Timesketch, SARIF and others; see
  [Advanced → Templating](Advanced.md#templating-and-formatting).
- `--package` writes every event and detection into one zip that opens offline in a
  browser; see [Zircolite Viewer](Viewer.md).
- `--dbfile` keeps the SQLite database, to query later or re-run rules with `--db-input`
  ([SQLite database files](#sqlite-database-files)).
- `--keepflat` saves the flattened events as JSON lines in `flattened_events_<RAND>.json`.
  It holds only events that passed the event and time filters; use `--no-event-filter` and
  drop the time bounds to keep everything.

## Configuration

Two separate files shape a run:

| File | Flag | Decides |
|------|------|---------|
| Field configuration, `config/config.yaml` by default | `-c`, `--config` | How events are reshaped: mappings, exclusions, aliases, splits, [transforms](Advanced.md#field-transforms), the [event filter](Advanced.md#early-event-filtering), timestamp detection |
| Run configuration, any YAML file | `-Y`, `--yaml-config` | Which logs, which rules, which outputs: the command line, in a file |

### Field mappings, exclusions and aliases

Logs often need reshaping before rules can match them. Edit `config/config.yaml`, or point
`-c` at your own copy (YAML, or JSON for older files).

```yaml
exclusions:               # drop these fields
  - xmlns

useless:                  # drop a field when its value is one of these
  - null

mappings:                 # rename a (possibly nested) field
  Event.System.EventID: EventID
  Event.EventData.CommandLine: CommandLine

alias:                    # copy a field under a new name
  CommandLine: cmd

split:                    # parse key=value strings into separate fields
  Hashes:
    separator: ","
    equal: "="
```

- **Mappings** rename a field and drop the original name. This is how nested paths become
  simple column names.
- **Aliases** copy a field and keep the original. They apply to raw and mapped names, not to
  fields made by splitting. The shipped file defines none.
- **Empty values are kept.** An event with `"ParentCommandLine": ""`, or an empty `<Data>`
  element in EVTX and XML, stores an empty string. So `ParentCommandLine: ''` and
  `ParentCommandLine|exists: true` match it, and `ParentCommandLine: null` matches only events
  without the field. A JSON field whose value is `null` is stored as absent: `exists` cannot
  tell it from a missing field. CSV is the exception, see [CSV](#csv). Adding `""` to `useless`
  makes empty fields absent again; Zircolite then warns that the loaded rules testing for `''`
  or using `exists` may evaluate empty fields differently than written: a test for `''` or
  `exists` cannot match one, and a filter on `''` stops excluding it. `--debug` writes the full
  list of those rules to the log file. Database input (`--db-input`, or a SQLite file found
  by auto-detection) was flattened by the run that built it, so `useless` does not apply to
  it and nothing is reported.
- **Unnamed `<Data>` elements**, which many Application-log sources use, are joined with
  newlines into `Data` (what rules test with `Data|contains`) and copied to `Message` when the
  event has none.

### Field splitting

Splitting turns a packed `key=value` string into separate fields that rules can match
directly. The shipped configuration splits `Hash`, `Hashes` and `ConfigurationFileHash`:

![A transform decodes a Base64 command line into a new field, then Hashes splits into SHA1, MD5 and SHA256 columns](pics/split-transform.svg)

```json
{ "Hashes": "SHA1=XX,MD5=X,SHA256=XXX,IMPHASH=XXXX" }
```

becomes, for the rules, `SHA1`, `MD5`, `SHA256` and `IMPHASH` fields beside `Hashes`. The
new names are cleaned like any field name (letters and digits only), and they never replace
a field the event already has, in any letter case. Splitting runs *after* transforms, so a
transform that replaces a value changes what gets split.

### Event filter and timestamp configuration

`config/config.yaml` also holds `event_filter`, described with the filter in
[Advanced → Early event filtering](Advanced.md#early-event-filtering), and
`timestamp_detection`:

```yaml
timestamp_detection:
  auto_detect: true
  default_field: SystemTime     # when no detection field is present
  detection_fields:
    - SystemTime                # Windows EVTX
    - UtcTime                   # Sysmon
    - "@timestamp"              # Elasticsearch / ECS
    - timestamp
    - _time                     # Splunk
```

A field named with `--timefield`, or `processing.time_field` in a run configuration, always
wins over detection.

### YAML configuration

A run configuration holds the options you would otherwise type:

```shell
python3 zircolite.py --generate-config my_config.yaml
python3 zircolite.py --yaml-config my_config.yaml
python3 zircolite.py --yaml-config my_config.yaml --events ./other_logs/   # the CLI wins
```

`--generate-config` writes every supported key, commented, at its default; it is the
reference for the schema, and `config/zircolite_example.yaml` is the same file. It refuses
to overwrite an existing file or follow a symlink. Feeding a fresh one back with `-Y`
changes nothing: keys whose default depends on something else (`output.file`,
`processing.time_field`, `rules.timestamp_format`) ship commented out.

- `input.format` accepts `evtx`, `json`, `json_array`, `xml`, `csv`, `sysmon_linux`,
  `auditd`, `evtxtract` and `sqlite` (`-D`).
- Quote `rule_prefilter: 'off'`: YAML reads a bare `off` as `false`.
- `parallel.min_workers` (default 1) and `parallel.adaptive` (default `true`) exist only in
  the file.
- Invalid configuration stops the run, listing every problem at once.

Command-line arguments override the file, with two exceptions:
- `--transform-category`, `--add-index` and `--remove-index` add to what the file lists;
- on/off settings can only be switched on: a flag cannot undo `package: true` or
  `recursive: false` from the file.

Some options have no equivalent key and must be passed on the command line: `-c`/`--config`,
`-q`/`--quiet`, `--profile-rules`, `--archive-password`, `--ask-archive-password`,
`--test-rules`, `--timesketch`, `--navigator-output`, `--transform-list`, `--pipeline-list`,
`-U`/`--update-rules`, `-v`/`--version`, `--generate-config` and `-Y`/`--yaml-config` itself.

## Troubleshooting

| Issue | What to try |
|-------|-------------|
| **Wrong format detected** | Pass a format flag (`--json-input`, `--xml-input`, …) |
| **Missing or wrong timestamp field** | `--timefield <column>` |
| **No detections** | Check that the ruleset fits the logs: `rules_windows_merged.json` covers Sysmon and the generic Windows channels, the Sysmon and generic rulesets only their own. Then check that field names match what the rules expect |
| **Out of memory** | `--working-db disk`, `--no-parallel`, or fewer `--parallel-workers` |
| **A run is slow** | `--profile-rules` finds the expensive rules; `--rulefilter` skips them |
| **Ruleset file not found** | Rulesets ship in `rules/`; `-U` reinstalls them |
| **`evtx` fails to install** | Only Windows ARM64 lacks a package: see [Internals → Windows ARM64](Internals.md#windows-arm64), or use a binary |
| **Exit `2` naming an unknown pipeline** | `-pl` lists the installed ones. A binary carries only those it was built with |
| **macOS refuses to open the binary** | `xattr -dr com.apple.quarantine <extracted directory>` |
| **`GLIBC_2.xx not found`** | The distribution predates glibc 2.28: use Docker or a source install |
| **`-U` reports stale sources** | The rules repository could not rebuild them; the previous rulesets are installed. Retry later |
| **`-U` exits `1` on a manifest mismatch** | Nothing was installed: the download was incomplete or caught mid-update. Retry later |
| **`-U` writes to `./rules` with a warning** | The binary's directory is read-only for you. Runs from that working directory still use the new rules |
| **A correlation raises no alert, and events were set aside** | The time field does not hold what the rule expects: check `--timefield`, and `--timestamp-format` for Unix time |
| **Correlations need SQLite 3.38** | This Python links an older SQLite (Ubuntu 22.04's, for one): use a newer Python, a binary or Docker |

`--debug` gives full tracebacks.

## Command-line options

`python3 zircolite.py -h` is always current. Some options have older spellings, kept for
compatibility:

| Documented form | Also accepted |
|-----------------|---------------|
| `-e`, `--events` | `--evtx` |
| `-j`, `--json-input` | `--jsononly`, `--jsonline`, `--jsonl` |
| `--json-array-input` | `--jsonarray`, `--json-array` |
| `-D`, `--db-input` | `--dbonly` |
| `-S`, `--sysmon-linux-input` | `--sysmon4linux`, `--sysmon-linux` |
| `-AU`, `--auditd-input` | `--auditd` |
| `-x`, `--xml-input` | `--xml` |
| `--evtxtract-input` | `--evtxtract` |
| `--csv-input` | `--csvonly` |
| `--csv` | `--csv-output` |
| `--keepflat` | `--keep-flat` |
| `-d`, `--dbfile` | `--db-file` |
| `-l`, `--logfile` | `--log-file` |
| `-L`, `--limit` | `--limit-results` |
| `-n`, `--nolog` | `--no-log` |
| `--timefield` | `--time-field` |
| `--unified-db` | `--all-in-one` |
| `-T`, `--templateOutput` | `--template-output` |

### Input files and filtering

| Option | Description |
|--------|-------------|
| `-e`, `--events` | Log file or directory |
| `-s`, `--select` | Keep only files whose *name* contains one of these strings (case-insensitive) |
| `-a`, `--avoid` | Skip files whose *name* contains one of these strings; applied after `--select` |
| `-f`, `--fileext` | File extension to look for |
| `-fp`, `--file-pattern` | Glob pattern, for a directory input |
| `--no-recursion` | Do not descend into subdirectories |
| `-A`, `--after` | Only events at or after this timestamp. Ignored with `--db-input` |
| `-B`, `--before` | Only events at or before this timestamp. Ignored with `--db-input` |
| `--no-event-filter` | Turn off the [early event filter](Advanced.md#early-event-filtering) |
| `--ask-archive-password` | Prompt for the password of encrypted ZIP or 7-Zip archives |
| `--archive-password` | The same password on the command line, visible to other local users |

### Input formats

| Option | Format | Default extension |
|--------|--------|-------------------|
| *(none)* | EVTX, or detected | `.evtx` |
| `-j`, `--json-input` | JSON lines | `.json`, `.jsonl`, `.ndjson` |
| `--json-array-input` | JSON array | `.json` |
| `-D`, `--db-input` | A saved database, or a directory of them | `.db`, `.sqlite`, `.sqlite3` |
| `-S`, `--sysmon-linux-input` | Sysmon for Linux | `.log` |
| `-AU`, `--auditd-input` | Auditd | `.log` |
| `-x`, `--xml-input` | XML | `.xml` |
| `--evtxtract-input` | EVTXtract output | `.log` |
| `--csv-input` | CSV | `.csv`, `.tsv` |

Directories are searched for these extensions plain and as `.gz`, `.bz2`, `.zip` and `.7z`.
`--fileext` or `--file-pattern` replaces them.

### Rules and rulesets

| Option | Description |
|--------|-------------|
| `-r`, `--ruleset` | Ruleset (JSON) or Sigma rules (YAML file or directory); repeatable |
| `-sr`, `--save-ruleset` | Save the converted ruleset |
| `-p`, `--pipeline` | pySigma pipeline; repeatable |
| `-pl`, `--pipeline-list` | List installed pipelines and exit |
| `--timestamp-format` | Time field format for converted correlation rules: `iso` (default), `unix`, `unix_ms`, `unix_us` |
| `--min-level` | Load only rules at this level or above: `informational`, `low`, `medium`, `high`, `critical`. A rule without a level counts as `informational` |
| `-R`, `--rulefilter` | Skip rules whose title contains this text (case-sensitive); repeatable |
| `--rule-status` | Load only rules with one of these statuses: `stable`, `test`, `experimental`, `deprecated`, `unsupported` ([Rule selection](Advanced.md#rule-selection)) |
| `--include-tag` | Load only rules carrying one of these tags, or a tag below one |
| `--exclude-tag` | Leave out rules carrying one of these tags; wins over `--include-tag` |
| `--test-rules` | Run [rule tests](#rule-testing) from a JSON file and exit |

### Output

| Option | Description |
|--------|-------------|
| `-o`, `--outfile` | Detections file (default `detected_events.json`, or `.csv` with `--csv`) |
| `--csv` | Write detections as CSV; one ruleset only |
| `--csv-delimiter` | CSV delimiter, one character (default `;`) |
| `-L`, `--limit` | Drop the results of any rule matching more than this many events (alerts, for a correlation), counted per database; `-1` disables it |
| `--keepflat` | Save the flattened events to `flattened_events_<RAND>.json` (JSON lines) |
| `-d`, `--dbfile` | Save the logs to an SQLite database |
| `-l`, `--logfile` | Log file name |
| `-n`, `--nolog` | Write neither the log file nor the detections file. Outputs asked for by name (`--template`, `--dbfile`, `--keepflat`, `--package`, `--timeline`) are still written |
| `--profile-rules` | Time each rule and print a report; processes files one at a time |

### Timeline options

| Option | Description |
|--------|-------------|
| `--timeline` | Write a [timeline](#timeline) as CSV, JSON lines for `.jsonl` and `.ndjson`, or JSON lines on stdout for `-` (default name `timeline.csv`) |
| `--timeline-scope` | `all` (default) includes every ingested record and correlation alert. Use `detections` for one row per detection. |
| `--timeline-profile` | Columns: `minimal`, `standard` (default), `full`, or a profile of the timeline configuration |
| `--timeline-config` | Timeline configuration (default `config/timeline.yaml`) |
| `--keep-duplicates` | Keep duplicate detection rows in `detections` scope. The default scope keeps every collected copy. |
| `--timezone` | Time zone of the timestamps: `UTC` (default), `local`, an offset such as `+02:00`, or a name such as `Europe/Paris` |

Typed without `--timeline`, the other timeline options stop the run. In a run configuration they are
settings for the runs that write one.

### Templates and the Viewer

| Option | Description |
|--------|-------------|
| `-t`, `--template` | Jinja2 template; repeatable |
| `-T`, `--templateOutput` | Output file for the matching template |
| `--template-append` | Append to template output instead of overwriting; see [Append mode](Advanced.md#append-mode) |
| `--timesketch` | Export detections as `timesketch-<RAND>.jsonl` |
| `--navigator-output` | ATT&CK Navigator layer → `navigator-<RAND>.json`, or a name you give |
| `-G`, `--package` | Write a [Zircolite Viewer](Viewer.md) package |
| `--package-dir` | Existing directory for the package (default: the working directory) |
| `--package-explore-index` | Build a viewer package with an extra chronological index for Explore and host, channel or EventID filters |

### Processing

| Option | Description |
|--------|-------------|
| `-c`, `--config` | Field configuration file, YAML or JSON (default `config/config.yaml`) |
| `-LE`, `--logs-encoding` | Encoding of text-based inputs: Sysmon for Linux, Auditd, EVTXtract, CSV |
| `--timefield` | Timestamp column. Unset, it is detected, falling back to `SystemTime` |
| `--strict` | Stop at the first malformed EVTX chunk instead of skipping it |
| `--unified-db` | One database for all files, as cross-file correlation needs |
| `--no-auto-mode` | Turn off [automatic mode selection](Advanced.md#automatic-processing-optimization) |
| `-P`, `--no-parallel` | Process files one at a time, and a large EVTX file whole rather than in [slices](Advanced.md#automatic-processing-optimization); `--package` also copies each database's events in one process |
| `-w`, `--parallel-workers` | Maximum worker count (default: auto); also caps the processes `--package` copies one database's events with ([details](Internals.md#package-pipeline)) |
| `--executor` | Worker type: `auto` (default), `thread` or `process` |
| `--slice-size` | How much of a large EVTX file one [slice](Advanced.md#automatic-processing-optimization) spans, in MiB: `auto` (default: 128, or less for a small input or little memory per core) or a number |
| `--parallel-memory-limit` | Memory use, in percent, above which new work waits (default 85) |
| `--add-index` | Index these columns |
| `--remove-index` | Drop these indexes by name |
| `--auto-index` | Index the N columns most rules filter on (N = 5 when bare, 0 when omitted) |
| `--all-transforms` | Enable every [transform](Advanced.md#field-transforms), ignoring `source_condition` |
| `--transform-category` | Enable transforms by category; repeatable |
| `--transform-list` | List transform categories and exit |

### Performance

| Option | Description |
|--------|-------------|
| `--performance-json` | Write a JSON report of stage timings, the kernel, prefilter use per file and sampled memory |
| `--flatten-backend` | `auto` (default): compiled kernel if current, else Python; `python`; `cython`: stop when the compiled kernel cannot be used |
| `--rule-prefilter` | [Literal prefilter](Internals.md#rule-execution): `auto` (default), `literal` (always build it) or `off` |
| `--working-db` | `memory` (default) or `disk`: keep working databases in temporary files. Unrelated to `--dbfile` |
| `--working-db-dir` | Existing directory for those files (default: the system temporary directory) |
| `--sqlite-cache-mib` | Page cache per on-disk working database, in MiB (default 64) |

The performance report's `status` is `complete`, `partial`, `failed` or `interrupted`. In
parallel runs its stage times are summed across workers and can exceed the wall-clock time.
Each ruleset's SQL analysis is [cached between runs](Internals.md#rule-execution):
`ZIRCOLITE_CACHE_DIR` moves the cache and `ZIRCOLITE_NO_CACHE=1` turns it off.
These variables also control the compressed viewer-asset cache used by `--package`;
that cache never contains events or run metadata.

### General

| Option | Description |
|--------|-------------|
| `-Y`, `--yaml-config` | [Run configuration](#yaml-configuration) file |
| `--generate-config` | Write a commented run configuration and exit |
| `-U`, `--update-rules` | Update the rulesets in `rules/` |
| `-q`, `--quiet` | Final results, warnings and errors |
| `--debug` | Debug logging and full tracebacks |
| `-v`, `--version` | Print the version |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | The run completed, with or without detections. Files read only in part are named on the console |
| `1` | The run did not happen or did not finish: no matching file, no rule loaded, a selection that leaves zero rules outside an all-events timeline, a `--strict` parse error, an unreadable `--timefield` value or time bound, an inverted time range, a `--limit` of `0` or below `-1`, a missing template, a per-file database name (`save_a.json.db`) that already exists, a failing `--test-rules` case, a failed package, report or timeline, an invalid timeline configuration, or a configuration that cannot be honoured |
| `2` | The command line cannot run as given: an unknown or conflicting flag, no events path, `--csv` with several rulesets, a `--csv-delimiter` longer than one character, `--all-transforms` with `--transform-category`, an output that is also an input or another output, `--dbfile` on an existing path or with parallel files, an unknown pipeline, a tag that is empty, holds a comma or starts or ends with a dot, an empty `--rulefilter`, a timeline option without `--timeline`, a timeline neither CSV nor JSON lines or with an unknown profile or time zone, `--timeline` with `--test-rules`, or a `--generate-config` that could not be written |
| `130` | Interrupted with `Ctrl+C` |
