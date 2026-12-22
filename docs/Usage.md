# Usage

[Install](#requirements-and-installation) · [Run a scan](#basic-usage) ·
[Choose rules](#rulesets-and-rules) · [Export a timeline](#timeline) ·
[Reuse a database](#sqlite-database-files) · [Troubleshoot](#troubleshooting) ·
[CLI reference](#command-line-options) · [Check exit codes](#exit-codes)

## Requirements and installation

Zircolite runs on Linux, macOS and Windows. In the examples, replace `python3 zircolite.py`
with the launcher for your installation.

| Installation | Requirements | Launcher |
|--------------|--------------|----------|
| [Standalone binary](#standalone-binaries) | Extract the whole zip | `./Zircolite` or `.\Zircolite.exe` on Windows |
| [Docker](#docker) | Docker and mounted input and output folders | [Full Docker command](#docker) |
| [Source with PDM](#from-source) | Python 3.12–3.14 and PDM | `pdm run python3 zircolite.py` |
| [Source with uv](#from-source) | Python 3.12–3.14 and uv | `uv run python3 zircolite.py` |

For faster scans from source, install a [C compiler](#c-compiler-for-native-acceleration)
before installing Zircolite. On Windows, use `python` for source installs. PowerShell
continues a line with a backtick where the examples end one with `\`.

### Standalone binaries

Each [GitHub release](https://github.com/wagga40/Zircolite/releases) publishes one zip per
platform, and a `SHA256SUMS` file to check them against. A zip carries its own Python, every
dependency, the compiled flattening kernel and the pySigma pipelines `sysmon`,
`windows-logsources` and `windows-audit`.

| Target | Archive | Minimum platform |
|--------|---------|------------------|
| `linux-x64` | `Zircolite-<version>-linux-x64.zip` | glibc 2.28: RHEL 8, Debian 10, Ubuntu 20.04 |
| `linux-arm64` | `Zircolite-<version>-linux-arm64.zip` | glibc 2.28 |
| `macos-arm64` | `Zircolite-<version>-macos-arm64.zip` | macOS 15, Apple silicon |
| `windows-x64` | `Zircolite-<version>-windows-x64.zip` | Windows 10 |
| `windows-arm64` | `Zircolite-<version>-windows-arm64.zip` | Windows 10, ARM64 |

There is no binary for Intel Macs or for musl-based distributions such as Alpine. Install
from source on an Intel Mac. On Alpine use Docker: duckdb and google-re2 publish no musl
wheels, so a source install would compile both.

Download the archive and `SHA256SUMS` into one directory, then check, extract and run.

#### Linux

```shell
sha256sum --check --ignore-missing SHA256SUMS
unzip -q Zircolite-<version>-linux-x64.zip -d ~/tools
~/tools/Zircolite-<version>-linux-x64/Zircolite --events /cases/host1/
```

`unzip` keeps the executable bit. After a tool that drops it, run `chmod +x Zircolite`.

#### macOS

```shell
shasum -a 256 --check --ignore-missing SHA256SUMS
unzip -q Zircolite-<version>-macos-arm64.zip -d ~/tools
xattr -dr com.apple.quarantine ~/tools/Zircolite-<version>-macos-arm64
~/tools/Zircolite-<version>-macos-arm64/Zircolite --events /cases/host1/
```

The binaries are not signed, so macOS refuses a downloaded copy until `xattr` has cleared
the quarantine flag from the whole extracted directory. Once is enough. `unzip` and Archive
Utility keep the symlinks the build needs; after any other tool, extract again.

#### Windows

```powershell
Get-FileHash Zircolite-<version>-windows-x64.zip      # compare with its line in SHA256SUMS
Expand-Archive Zircolite-<version>-windows-x64.zip -DestinationPath C:\Tools
C:\Tools\Zircolite-<version>-windows-x64\Zircolite.exe --events C:\cases\host1\
```

#### The extracted directory

```text
Zircolite-<version>-<target>/
├── Zircolite                         Zircolite.exe on Windows
├── _internal/                        Python, the libraries, built-in copies of the directories below
├── config/  rules/  templates/  gui/viewer/     editable; they override the built-in copies
└── docs/  pics/  README.md  LICENSE  THIRD_PARTY_LICENSES
```

> [!IMPORTANT]
> Keep the directory whole: the executable cannot run without `_internal/`.

- **Run it from anywhere.** Relative paths to shipped files (`rules/…`, `templates/…`,
  `config/…`) resolve against the working directory first, then against the package. Zircolite
  warns when a default you did not name comes from the working directory, where a stray copy
  could change the results.
- **Updating rules.** `-U` writes to the `rules/` beside the executable, or to `./rules`, with a
  warning, when that directory is read-only.
- **Pipelines.** A binary applies only the pipelines it was built with (`-pl` lists them).
- **Provenance.** The [GitHub CLI](https://cli.github.com/) verifies where an archive was built:
  `gh attestation verify Zircolite-<version>-<target>.zip --repo wagga40/Zircolite`.

### Docker

The [wagga40/zircolite](https://hub.docker.com/r/wagga40/zircolite) image carries every
dependency and the rulesets of the day it was built. Mount the logs read-only and a results
folder writable, with absolute host paths.

**macOS and Windows** (Docker Desktop, OrbStack):

```shell
docker run --rm --tty \
    -v <logs folder>:/case/input:ro \
    -v <results folder>:/case/output \
    wagga40/zircolite:latest \
    --events /case/input \
    -o /case/output/detected_events.json
```

**Linux.** The image runs as an unprivileged user, which on a Linux host cannot write into
folders you own. Run as yourself, and put the log file beside the results:

```shell
docker run --rm --tty --user "$(id -u):$(id -g)" \
    -v <logs folder>:/case/input:ro \
    -v <results folder>:/case/output \
    wagga40/zircolite:latest \
    --events /case/input \
    -o /case/output/detected_events.json -l /case/output/zircolite.log
```

- **Your own rules** go in a mounted directory: `--ruleset /case/input/my_rules.yml`. They are
  [analysed](#performance) again on every run, about 2 seconds for a ruleset the size of the
  default one, unless a volume keeps the result: `-v zircolite-cache:/opt/zircolite/cache`,
  without `--user`.
- **Other outputs** default to the working directory and disappear with the container. Name a
  place under `/case/output`: `--package-dir /case/output`,
  `--timeline /case/output/timeline.csv` or `--keepflat /case/output/flattened.jsonl`.
- **To build the image yourself**, run `docker build . -t <name>` or `task docker-build`.

### From source

Clone the repository, then install with [PDM](https://pdm-project.org/latest/) or
[uv](https://docs.astral.sh/uv/).

```shell
git clone https://github.com/wagga40/Zircolite.git
cd Zircolite
```

| | PDM | uv |
|---|-----|----|
| Install | `pdm use -f 3.14`, then `pdm install` | `uv sync --python 3.14+gil` |
| Install without the `dev` group | `pdm install --prod` | `uv sync --no-dev` |
| Add a [pipeline](#pipelines) | `pdm add pysigma-pipeline-<name>` | `uv add pysigma-pipeline-<name>` |
| Missing Python 3.14 | `pdm python install 3.14` | Downloaded by `uv sync` |
| Lock file | `pdm.lock`, tracked in the repository | Its own `uv.lock`, resolved locally |

- **Name the interpreter.** Otherwise PDM and uv may pick Python 3.15 or a free-threaded build,
  which lack wheels for some dependencies. `+gil` excludes the latter.
- **Try the [sample scan](#basic-usage)** with `pdm run` or `uv run`. In an activated
  environment, `python3 -m zircolite` works from any directory.
- **The `dev` group** holds the tests, the linters and PyInstaller.
- **[Poetry](https://python-poetry.org/) 2.2+** works too: `poetry install` (`--without dev`
  leaves the group out), then `poetry run python3 zircolite.py …`.
- **Windows ARM64** has no `evtx` package on PyPI: use a binary, or see
  [Internals → Windows ARM64](Internals.md#windows-arm64).

<a id="the-c-compiler-is-a-prerequisite-not-an-option"></a>

#### C compiler for native acceleration

Installing compiles the flattening kernel, which then flattens events more than twice as fast.
Without a compiler, installation warns and Zircolite runs the same code as Python. Install the
toolchain first:

| Platform | Prerequisite |
|----------|--------------|
| Debian, Ubuntu | `apt install build-essential python3-dev` |
| RHEL, Fedora, Rocky | `dnf install gcc python3-devel` |
| macOS | `xcode-select --install` |
| Windows | [Build Tools for Visual Studio](https://visualstudio.microsoft.com/visual-cpp-build-tools/), "Desktop development with C++" |

- The **Summary** panel shows the kernel used by the scan (`auto → cython` or
  `auto → python`, with the reason). `--flatten-backend cython` refuses to run without it.
- `ZIRCOLITE_REQUIRE_NATIVE=1` makes the install fail instead of falling back, as the
  Docker image and the release builds do.

## Basic usage

Give `--events` (`-e`) a file or directory. Try the Sysmon sample from the source
checkout or substitute your own log.

```shell
python3 zircolite.py --events tests/fixtures/sample_bitsadmin.evtx
```

![A Zircolite run: command, detection table and summary panel](pics/zircolite-run.svg)

- **Check the Files count.** Zircolite [detects one format](#automatic-log-type-detection) per
  run: in a directory with EVTX and JSON lines, it scans the EVTX. Run again with `--json-input`
  and another `-o` for the rest. [File filters](Advanced.md#file-filters) narrow the search,
  which is recursive.
- **Choose rules.** The default is `rules/rules_windows_merged.json`. Repeat `--ruleset` (`-r`)
  to combine [compiled JSON and native Sigma YAML](#rulesets-and-rules):
  `-r rules/rules_windows_merged.json -r schtasks.yml`.
- **Find results** in the working directory: `detected_events.json` (`.csv` with `--csv`) and
  `zircolite.log`. `--nolog` suppresses both.

The sample produces one detection. This excerpt shows the rule, its SQL and the matching event.

```json
[
  {
    "title": "File Download Via Bitsadmin - Sysmon",
    "id": "d059842b-6b9d-4ed1-b5c3-5b89143c6ede",
    "description": "Detects usage of bitsadmin downloading a file",
    "sigmafile": "rules/windows/process_creation/proc_creation_win_bitsadmin_download.yml",
    "sigma": ["SELECT * FROM logs WHERE Channel='Microsoft-Windows-Sysmon/Operational' AND …"],
    "rule_level": "medium",
    "tags": ["attack.persistence", "attack.execution", "attack.stealth", "…"],
    "count": 1,
    "matches": [
      {
        "SystemTime": "2025-12-10T04:33:20.5627827Z",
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

Rulesets carry every level. `--min-level medium` loads only the rules at that level and above,
and [other options](Advanced.md#rule-selection) select by status, tag or title. Each file keeps
its source's licence, in `rules/licenses/`. The rules repository documents
[how each ruleset is built](https://github.com/wagga40/Zircolite-Rules-v2/blob/main/docs/rulesets.md).

**Updating.** `python3 zircolite.py -U` (or `task update-rules`) refreshes `rules/`. Every
download is checked against the release manifest first: a mismatch leaves `rules/` untouched and
exits `1`. A source that failed to rebuild upstream keeps its last published rulesets and is
reported as stale.

A JSON ruleset is an array of rules, each with its `title`, `level`, `tags` and the SQL it runs
(`rule`). Correlation and [keyword](#keyword-search) rules carry more fields and a
`schema_version`; a ruleset of a schema newer than Zircolite knows is refused.

### Native Sigma rules

Pass YAML rules directly; Zircolite converts them with
[pySigma](https://github.com/SigmaHQ/pySigma):

```shell
python3 zircolite.py --events sample.evtx -r schtasks.yml
python3 zircolite.py --events sample.evtx -r ./sigma/rules/windows/process_creation
```

Conversion prints one line per path, such as
`Converted 245 rules (3 invalid skipped, 2 failed)`, and a warning names the files and rules it
could not convert. The others still run. `-sr`/`--save-ruleset` saves the result as JSON.

### Pipelines

pySigma pipelines adapt rules to a log source, for instance by adding `EventID=1` to Sysmon
process-creation rules, so pick the ones that match your logs. None applies by default;
`sysmon`, `windows-logsources` and `windows-audit` ship with Zircolite.

```shell
python3 zircolite.py -pl
python3 zircolite.py --events sample.evtx -r schtasks.yml -p sysmon -p windows-logsources
```

Every pipeline applies to all the YAML of the run. Pipelines run by priority (`sysmon` before
`windows-logsources`, whichever you name first), then in the order given: name `windows-audit`
before `windows-logsources`. An unknown name exits `2`. Add others with
`pdm add pysigma-pipeline-<name>` or `uv add pysigma-pipeline-<name>`.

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

  A rule that only feeds a correlation is not reported on its own, unless the correlation
  sets `generate: true` in its `correlation:` block. A correlation naming a rule no path
  defines is reported and skipped.

A correlation match is an **alert**, not an event. Each alert carries its group keys,
window, metric and the evidence events behind it:

```json
{
  "title": "Many cmd.exe on one host",
  "…": "…",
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
      "SystemTime": "2019-04-30T20:35:12.450Z",
      "…": "…"
    }
  ]
}
```

- **Counts.** `count` and `alert_count` count alerts, as does `--limit`; `event_count` counts the
  distinct events behind them.
- **Time.** The time field holds the moment the alert occurred, so timelines place it like an
  event. Times inside the alert are Unix seconds. String group keys are lower-cased; the evidence
  keeps the original.
- **Windows.** A condition without a negation looks back over `[t - timespan, t]` from each event
  time, and every qualifying moment is its own alert. Ordered stages need strictly increasing
  timestamps.
- **Absence** (`a and not b`) looks ahead over `[t, t + timespan]` and decides once that deadline
  has passed. A deadline beyond the last readable timestamp of the input is counted as
  `incomplete_window`, never as an alert.

  ![Failed logons per user: a 5-minute window looks back from each event and each moment with 3 or more is its own alert. A logon with no logoff alerts at its deadline, and a window still open at the end of input is reported as incomplete_window.](pics/correlation-windows.svg)

- **Timestamps.** The time field must hold ISO 8601 text, as EVTX, XML, Sysmon for Linux and
  Auditd events do. For Unix time, convert the YAML with `--timestamp-format unix`, `unix_ms` or
  `unix_us`. A compiled ruleset keeps the format it was converted with: ISO 8601 `SystemTime` for
  those `-U` installs.
- **Diagnostics.** Events whose time cannot be read, or that lack a group-by field, are counted in
  `diagnostics`, and a warning names the rule. Events whose group-by field is empty form a group
  of their own.
- **Several files.** Auto mode [combines log files](Advanced.md#automatic-processing-optimization)
  when a correlation rule is loaded. With `--no-auto-mode`, add `--unified-db`, or each rule sees
  one file at a time. Saved databases (`--db-input`) always run separately.
- **Cost.** A correlation reads the whole events table, turns off the
  [event filter](Advanced.md#early-event-filtering), and repeats an event in the alert of every
  window that holds it. `--limit` discards a noisy rule's alerts, not the work.
  `--working-db disk` keeps large inputs out of memory.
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
`_sigma_fulltext` column, read before mappings, exclusions and transforms, so a word in an
excluded or transformed value still matches. The column never reaches any output.

- **When.** Only with keyword rules loaded, from Sigma YAML or a ruleset converted with keyword
  support. The shipped rulesets have none.
- **Cost.** Every value is stored twice, so ingestion slows and the database grows.
- **Saved databases.** `--dbfile` keeps the text for `--db-input`. In a database saved without it,
  keyword rules are reported as rule errors while the others run: ingest the events again.
- **Reserved name.** A mapping, alias or transform `alias_name` called `_sigma_fulltext` stops the
  run while keyword rules are loaded.

### Why you should build your own rulesets

The default rulesets convert SigmaHQ's Windows and Linux rules (`rules`,
`rules-emerging-threats` and `rules-threat-hunting`) without filtering for your environment, so
some will be noisy or slow on your data. Find slow rules with
[`--profile-rules`](#rule-performance-profiling), skip rules with `--rulefilter`, or convert only
what fits your log sources with [sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```shell
uv tool install sigma-cli --with pysigma-backend-sqlite --with pysigma-pipeline-sysmon --with pysigma-pipeline-windows
git clone https://github.com/SigmaHQ/sigma.git && cd sigma

sigma convert -t sqlite -f zircolite -p sysmon -p windows-logsources rules/windows/ -s -o rules.json         # Sysmon
sigma convert -t sqlite -f zircolite -p windows-audit -p windows-logsources rules/windows/ -s -o rules.json   # without Sysmon
```

`-f zircolite` selects Zircolite's format, `-p` names a pipeline and `-s` skips rules that
fail. For correlation rules, add `-O timestamp_field=SystemTime -O event_id_field=row_id`
(and `-O timestamp_format=unix` for Unix time); for [keyword rules](#keyword-search), add
`-O fulltext_field=_sigma_fulltext`. Converting with `-r` does all of this for you.

### Rule testing

`--test-rules` checks rules against flat events using the column names **after field
mappings**. Save this JSON array as `rule_tests.json`. Each entry identifies a rule by
`title` or `id`.

```json
[
  {
    "id": "test-rule-001",
    "true_positive": [{ "CommandLine": "powershell.exe -c Get-Process", "EventID": 4688 }],
    "true_negative": [{ "CommandLine": "notepad.exe document.txt", "EventID": 4688 }]
  }
]
```

Run it against the sample ruleset in the source checkout.

```shell
python3 zircolite.py --ruleset tests/fixtures/sample_ruleset.json --test-rules rule_tests.json
```

The PowerShell rule passes both checks, and the three rules without cases are skipped. At least
one `true_positive` event must match and no `true_negative` event may; an empty list skips that
check. Zircolite exits `1` for a failed case or an unknown rule.

## Input formats

### Automatic log type detection

Zircolite detects the format and the timestamp field, so format flags are rarely needed. It reads
the file's magic bytes, then its structure in a 64 KB sample, then its extension:

```text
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
| CSV | The `.csv` or `.tsv` extension, or one delimiter used alike on the first lines; `Channel` and `EventID` headers mark Windows events | Detected |
| Other JSON, JSON lines or XML | Field scan with a regex fallback | Detected |

Compressed files are opened first, and their content is detected. In a directory, Zircolite looks
for `.evtx` files and, finding none, samples the others and scans those with the detected
extension; `--fileext` and `--file-pattern` always win. A format flag (`--json-input`,
`--xml-input`, …) skips detection.

### Timestamp detection

For recognised sources, Zircolite uses the field in the [table above](#automatic-log-type-detection).
For other logs it tries the names in `timestamp_detection.detection_fields`, then scores fields by
name and value. A date inside free text does not count.

To choose the field yourself, give `--timefield` the column name **after field mappings**: with
`mappings: {timestamp: SystemTime}` that is `SystemTime`, and without a mapping `@timestamp`
becomes `timestamp`.

For example, the sample JSON is recognised as Sysmon, whose field is `UtcTime`, but its four
events only have `SystemTime`:

```shell
python3 zircolite.py -e tests/fixtures/sample_events.json --timefield SystemTime --timeline
```

See [Time filters](Advanced.md#time-filters) for how missing timestamps affect a date range.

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
| `.gz`, `.bz2` | The content is detected. Keep the inner extension in the name (`logs.json.gz`): a directory scan selects files by it |
| `.zip` | One file inside. Encrypted archives must use ZipCrypto: Python cannot read WinZip AES, so repack those as `.7z` |
| `.7z` | One file inside. Uses `py7zr` |

```shell
python3 zircolite.py --events logs.json.gz
python3 zircolite.py --events export.json.7z --ask-archive-password
```

The password of an encrypted archive comes from `--ask-archive-password` (a silent prompt),
`--archive-password`, or the `ZIRCOLITE_ARCHIVE_PASSWORD` environment variable, which suits
unattended runs. A missing or wrong password stops the run with exit `1` if it is met while the
format is detected; later, the archive is reported and the run is partial.

> [!WARNING]
> Avoid `--archive-password` on shared hosts: other local users can read a running
> process's command line.

### SQLite database files

`--dbfile` saves the events that passed the scan's filters. Add `--no-event-filter` when the
database is for **different rules**, or the first ruleset can discard events that later rules need.

```shell
python3 zircolite.py --events logs/ --unified-db --no-event-filter --dbfile output.db
python3 zircolite.py --events output.db --db-input -r rules/rules_windows_all.json -o replay.json
```

`--db-input` skips parsing and flattening. For [keyword rules](#keyword-search), load one during
the first scan too, so the database keeps the original values.

- A unified run writes one database at the exact path you give. Zircolite never overwrites an
  existing one.
- A per-file run names each database after its input: `--dbfile save.db` over `a.json` and
  `b.json` writes `save_a.json.db` and `save_b.json.db`. Several files then need `--no-parallel`.
  Point `--db-input` at the directory to run rules over all of them.
- A database that cannot be read, or has no `logs` table, is skipped and the run is marked
  partial. If none can be analysed, the run exits `1`.

#### Database indexes

Zircolite indexes `EventID` (`idx_eventid`) and `(Channel, EventID)` (`idx_channel_eventid`), or
only `Channel` (`idx_channel`) when there is no `EventID`. The indexes you add are named
`idx_<column>`.

```shell
python3 zircolite.py --events logs/ --add-index Computer SystemTime     # add
python3 zircolite.py --events logs/ --remove-index idx_channel_eventid  # drop by name
python3 zircolite.py --events logs/ --auto-index 8                      # let Zircolite choose
```

`--auto-index N` indexes the N columns (5 when the flag is bare) that the most rules filter on. It
combines with `--add-index`.

## Output

### Terminal

During a scan, one live line shows the current file, step and progress, with a row per busy worker
in parallel runs. The detection table then orders rules by severity and match count. A scan of
several files also lists the five with the most detections; `--full-file-list` (or
`output.full_file_list: true`) lists them all. Unified runs have no per-file list.

Check **Status**, **Files** and **Events** in the **Summary** before interpreting the
detections. For the [sample scan](#basic-usage), expect these lines:

```text
  Status           Scan complete
▤ Files            1
≡ Events           1
◎ Detections        1 MED
∑ Matched          1 event match across 1 rule
↳ Detections file  detected_events.json
```

- **Coverage** counts distinct rules, however many files each one matched in.
- **Matched** counts event matches and correlation alerts apart.
- **Scan partial** means some results may be missing: the warnings name the files or rules.

`-q` hides routine progress and keeps the summary, warnings and errors.

### CSV detection output

`--csv` writes one flat table: the event fields plus `rule_title`, `rule_description`,
`rule_level` and `rule_count`. Correlation alerts add their own columns, with nested values as JSON
text. `--csv` accepts a single ruleset and no templates.

- Fields that differ only by case (Sysmon's `ProcessId`, the Windows Filtering Platform's
  `ProcessID`) get one column each.
- Newlines inside a value become spaces, and a value starting with `=`, `+`, `-`, `@` or a tab gets
  a leading `'`, so it cannot run as a spreadsheet formula. Use JSON for exact values.

### Timeline

`--timeline` writes every ingested event in time order, whether or not a rule matched it, plus one
row per correlation alert. `--timeline-scope detections` writes one row per detection instead.

```shell
python3 zircolite.py -e logs/ --timeline                    # timeline.csv
python3 zircolite.py -e logs/ --timeline case.jsonl --timeline-profile full
python3 zircolite.py -e logs/ --timeline detections.csv --timeline-scope detections
python3 zircolite.py -e logs/ --timeline - | jq 'select(.Level == "high")'
```

- **Format.** The name decides: CSV for `.csv`, JSON lines for `.jsonl` and `.ndjson`. `-` sends
  JSON lines to stdout and everything else to stderr. The CSV uses commas and defuses formulas as
  the [CSV detection output](#csv-detection-output) does. A missing value is `-` in the CSV,
  `null` in JSON.
- **Time zone.** Timestamps are in UTC unless `--timezone` names another zone: `local`, an offset
  such as `+05:30`, or a name such as `Europe/Paris`. Only the text changes, never the order.
- **Order.** Rows follow the `--timefield` value. Those whose time is missing or malformed come
  last, and the console reports how many there are.
- **Other options.** `-n` does not stop the timeline. `--limit` drops a rule's results from it.

| Profile | Columns |
|---------|---------|
| `minimal` | `Timestamp`, `Computer`, `Channel`, `EventID`, `Level`, `RuleTitle`, `Details` |
| `standard` (default) | `minimal`, plus `RecordID`, `ExtraFields`, `RuleID`, `Tactics`, `Techniques`, `SourceFile` |
| `full` | `standard` with `AllFields`, every field of the event, instead of `ExtraFields` |

`Details` sums the event up as `Name: value ¦ Name: value`, with what some values mean
(`LogonType: 3 (Network)`), and `ExtraFields` holds the rest. To change them, or to add a profile
or a column of your own (`%Field%`), point `--timeline-config` at a copy of `config/timeline.yaml`:
see [Advanced → Timeline Details and value maps](Advanced.md#timeline-details-and-value-maps).
Timesketch reads both timelines:
[how to import them](Advanced.md#importing-a-zircolite-timeline-into-timesketch).

#### All-events timeline

The default scope, `all`, lists every record of every channel: the
[event filter](Advanced.md#early-event-filtering) is off, while file selection and
`--after`/`--before` still apply. A record collected twice gets two rows. Each profile gains
`RowType`, `EventTitle` and `MatchCount`; `standard` and `full` also gain the source and
correlation columns.

| Column | How to read it |
|--------|----------------|
| `RowType` | `event` for a source record, `correlation` for an alert, at the time it fired. Filter to `event` to count records |
| `EventTitle` | The kind of activity, from the event's [layout](Advanced.md#timeline-details-and-value-maps), or else its provider, channel, ID or type |
| `MatchCount`, `Level` | How many distinct rules matched the event, and the highest severity among them. Zero means no match under the selected rules and limits |
| `RuleTitle`, `RuleID`, `Matches` | The matching rules, highest severity first. `Matches`, in JSON lines only, holds their metadata as objects |
| `SourceFile`, `OriginalLogfile`, `EventRef` | The input, the file name the event recorded, and the event's reference within this export |
| `EvidenceRefs`, `EventCount`, `GroupKeys`, `WindowStart`, `WindowEnd` | For a correlation: the `EventRef` of each evidence event, how many there are, its group and its window |

To investigate a detection, filter to its host and read the `event` rows around its time: those
without a match show the logons, process starts and script blocks that surround it.

#### Detection timeline

![A live Security.evtx and its shadow copy each give detection rows; each part sorts its rows, the main process merges them in time order and drops the rows that repeat a record for the same rule; --timezone changes only how the timestamps are written](pics/timeline-merge.svg)

- **Same instant.** The most severe rule comes first.
- **Duplicates.** A log collected twice, such as a backup or a volume shadow copy, would list each
  detection twice. A row repeating a Windows record for the same rule (same computer, channel,
  record ID and time) is dropped, whichever file it came from. An event without a record ID is a
  copy only when it comes from a file of another name. The summary counts the rows dropped, and
  `--keep-duplicates` keeps them.

### Rule performance profiling

`--profile-rules` times every rule and prints the 20 slowest, highlighting those at or above 100 ms
and 500 ms. It disables parallel processing so that the timings compare. Skip what is too slow with
`--rulefilter`.

### Templates, the Viewer and saved data

- `--template` reshapes detections for Splunk, Elastic, Timesketch, SARIF and others; see
  [Advanced → Templating](Advanced.md#templating-and-formatting).
- `--package` writes every event and detection into one zip that opens offline in a
  browser; see [Zircolite Viewer](Viewer.md).
- `--dbfile` keeps the SQLite database, to query later or re-run rules with `--db-input`
  ([SQLite database files](#sqlite-database-files)).
- `--keepflat` saves the flattened events as JSON lines, in `flattened_events_<RAND>.json` or the
  file you name (`output.keep_flat` takes `true` or a file name). Keep it out of the input
  directory. It holds only the events that passed the filters: add `--no-event-filter` to keep
  them all.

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
exclusions:               # drop fields whose path contains one of these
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

- **Mappings** rename a field and drop the original name. This is how nested paths become simple
  column names.
- **Aliases** copy a field and keep the original. They apply to raw and mapped names, not to fields
  made by splitting.
- **One value per column.** An unmapped nested field is stored under its last key, and column names
  ignore case, so `file.name` left unmapped would share `Name` with `winlog.event_data.Name`. The
  shipped mappings give each ECS value its own column, for example `file.path` → `TargetFileName`
  and `dns.question.name` → `QueryName`.
- **Empty values are kept.** `"ParentCommandLine": ""` matches `ParentCommandLine: ''` and
  `ParentCommandLine|exists: true`; `ParentCommandLine: null` matches only events without the
  field. A JSON `null` and an empty [CSV](#csv) cell count as absent.
- **`useless: [""]`** makes empty fields absent again. Zircolite then warns about the loaded rules
  that test for `''` or use `exists`, since they can no longer match an empty field. It does not
  apply to database input.
- **Unnamed `<Data>` elements**, common in Application logs, are joined with newlines into `Data`,
  and copied to `Message` when the event has none.

### Field splitting

Splitting turns a packed `key=value` string into separate fields that rules can match
directly. The shipped configuration splits `Hash`, `Hashes` and `ConfigurationFileHash`:

![A transform decodes a Base64 command line into a new field, then Hashes splits into SHA1, MD5 and SHA256 columns](pics/split-transform.svg)

```json
{ "Hashes": "SHA1=XX,MD5=X,SHA256=XXX,IMPHASH=XXXX" }
```

becomes, for the rules, `SHA1`, `MD5`, `SHA256` and `IMPHASH` fields beside `Hashes`. They never
replace a field the event already has. Splitting runs *after* transforms, so a transform that
replaces a value changes what gets split.

### Event filter and timestamp configuration

In `config/config.yaml`, `event_filter` controls [early filtering](Advanced.md#early-event-filtering).
`timestamp_detection.detection_fields` sets the [timestamp search order](#timestamp-detection).
Choose a column with `--timefield` or `processing.time_field` in the run configuration.

### YAML configuration

A run configuration holds the options you would otherwise type. A new file leaves
`input.path` unset. Supply `--events` as below or set `input.path` before running.

```shell
python3 zircolite.py --generate-config my_config.yaml
python3 zircolite.py --yaml-config my_config.yaml --events tests/fixtures/sample_bitsadmin.evtx
```

`--generate-config` writes the same annotated defaults as `config/zircolite_example.yaml`, and
never overwrites a file. `output.file`, `processing.time_field` and `rules.timestamp_format` stay
commented out, because setting them changes how Zircolite chooses defaults.

- `input.format` accepts `evtx`, `json`, `json_array`, `xml`, `csv`, `sysmon_linux`, `auditd`,
  `evtxtract` and `sqlite` (`-D`).
- Quote `rule_prefilter: 'off'`: YAML reads a bare `off` as `false`.
- `parallel.min_workers` (default 1) and `parallel.adaptive` (default `true`) exist only in the
  file.
- Invalid configuration stops the run, listing every problem at once.

Command-line arguments override the file, with two exceptions:
- `--transform-category`, `--add-index` and `--remove-index` add to what the file lists
  (and `--timesketch` / `--navigator-output` append to `output.templates`);
- on/off settings can only be switched on: a flag cannot undo `package: true`,
  `recursive: false` or `output.format: csv` from the file.

Some options have no equivalent key and must be passed on the command line: `-c`/`--config`,
`-q`/`--quiet`, `--profile-rules`, `--archive-password`, `--ask-archive-password`,
`--test-rules`, `--timesketch`, `--navigator-output`, `--transform-list`, `--pipeline-list`,
`--build-rule-cache`, `-U`/`--update-rules`, `-v`/`--version`, `--generate-config` and `-Y`/`--yaml-config` itself.

## Troubleshooting

| Issue | What to try |
|-------|-------------|
| **Wrong format detected** | Pass a format flag (`--json-input`, `--xml-input`, …) |
| **Missing or wrong timestamp field** | Check the [mapped column name](#timestamp-detection). For Sysmon JSON with only `SystemTime`, use `--timefield SystemTime` |
| **No detections** | Check the file count, [ruleset](#rulesets-and-rules) and [field mappings](#field-mappings-exclusions-and-aliases) |
| **Out of memory** | [Use disk storage or fewer workers](Advanced.md#memory-usage) |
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

`--debug` writes more detail to the log file, such as the SQL error of a rule that failed, and
prints the traceback of a run configuration that fails to load.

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
| `-f`, `--fileext` | File extension to look for (leading dot optional) |
| `-fp`, `--file-pattern` | Glob pattern, for a directory input |
| `--no-recursion` | Do not descend into subdirectories |
| `-A`, `--after` | Drop events dated before this [UTC bound](Advanced.md#time-filters) (default `1970-01-01T00:00:00`). Ignored with `--db-input` |
| `-B`, `--before` | Drop events dated after this [UTC bound](Advanced.md#time-filters) (default `9999-12-12T23:59:59`). Ignored with `--db-input` |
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

Directories are searched for these extensions plain and as `.gz`, `.bz2`, `.zip` and `.7z`
(databases plain only). `--fileext` or `--file-pattern` replaces them.

### Rules and rulesets

| Option | Description |
|--------|-------------|
| `-r`, `--ruleset` | Ruleset (JSON) or Sigma rules (YAML file or directory); repeatable (default `rules/rules_windows_merged.json`) |
| `-sr`, `--save-ruleset` | Save the converted ruleset |
| `-p`, `--pipeline` | pySigma pipeline; repeatable |
| `-pl`, `--pipeline-list` | List installed pipelines and exit |
| `--timestamp-format` | Time field format for converted correlation rules: `iso` (default), `unix`, `unix_ms`, `unix_us` |
| `--min-level` | Load only rules at this level or above: `informational`, `low`, `medium`, `high`, `critical`. A rule without a level counts as `informational` |
| `-R`, `--rulefilter` | Skip rules whose title contains this text (case-sensitive); repeatable |
| `--rule-status` | Load only rules with one of these statuses: `stable`, `test`, `experimental`, `deprecated`, `unsupported`; repeatable. A rule without a status counts as `experimental` ([Rule selection](Advanced.md#rule-selection)) |
| `--include-tag` | Load only rules carrying one of these tags, or a tag below one (case-insensitive, repeatable) |
| `--exclude-tag` | Leave out rules carrying one of these tags, or a tag below one (case-insensitive, repeatable); wins over `--include-tag` |
| `--test-rules` | Run [rule tests](#rule-testing) from a JSON file and exit |

### Output

| Option | Description |
|--------|-------------|
| `-o`, `--outfile` | Detections file (default `detected_events.json`, or `.csv` with `--csv`) |
| `--csv` | Write detections as CSV; one ruleset only, cannot be combined with templates |
| `--csv-delimiter` | CSV delimiter, one character (default `;`) |
| `-L`, `--limit` | Drop the results of any rule matching more than this many events (alerts, for a correlation), counted per database; `-1` disables it |
| `--keepflat` | Save the flattened events as JSON lines, to `flattened_events_<RAND>.json` or to the file named after it |
| `-d`, `--dbfile` | Save ingested events to [SQLite](#sqlite-database-files) |
| `-l`, `--logfile` | Log file name (default `zircolite.log`) |
| `-n`, `--nolog` | Write neither the log file nor the detections file. Outputs asked for by name (`--template`, `--dbfile`, `--keepflat`, `--package`, `--timeline`, `--performance-json`) are still written |
| `--profile-rules` | Time each rule and print a report; disables parallel processing |

### Timeline options

| Option | Description |
|--------|-------------|
| `--timeline` | Write a [timeline](#timeline) as CSV, JSON lines for `.jsonl` and `.ndjson`, or JSON lines on stdout for `-` (default name `timeline.csv`) |
| `--timeline-scope` | `all` (default): every ingested record and correlation alert. `detections`: one row per detection |
| `--timeline-profile` | Columns: `minimal`, `standard` (default), `full`, or a profile of the timeline configuration |
| `--timeline-config` | Timeline configuration (default `config/timeline.yaml`) |
| `--keep-duplicates` | Keep duplicate rows in `detections` scope. The default scope always does |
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
| `--package-explore-index` | Add an [index](Viewer.md#making-a-package) that speeds up large packages (implies `--package`) |

### Processing

| Option | Description |
|--------|-------------|
| `-c`, `--config` | Field configuration file, YAML or JSON (default `config/config.yaml`) |
| `-LE`, `--logs-encoding` | Encoding of text-based inputs: Sysmon for Linux, Auditd, EVTXtract, CSV |
| `--timefield` | Timestamp column. Unset, it is detected, falling back to `SystemTime` |
| `--strict` | Stop at the first malformed EVTX record or chunk instead of skipping it; disables parallel processing |
| `--unified-db` | One database for all files, as cross-file correlation needs |
| `--no-auto-mode` | Disable [automatic mode selection](Advanced.md#automatic-processing-optimization). Use `--unified-db` to correlate across files |
| `-P`, `--no-parallel` | Process files one at a time, and a large EVTX file whole rather than in [slices](Advanced.md#automatic-processing-optimization) |
| `-w`, `--parallel-workers` | Maximum worker count (default: auto) |
| `--executor` | Worker type: `auto` (default), `thread` or `process` |
| `--slice-size` | How much of a large EVTX file one [slice](Advanced.md#automatic-processing-optimization) spans, in MiB: `auto` (default) or a number |
| `--parallel-memory-limit` | Memory use, in percent, above which new work waits (default 85) |
| `--add-index` | Index these columns; repeatable (accepts multiple values) |
| `--remove-index` | Drop these indexes by name; repeatable (accepts multiple values) |
| `--auto-index` | Index the N columns most rules filter on (N = 5 when bare, 0 when omitted) |
| `--all-transforms` | Enable every [transform](Advanced.md#field-transforms), ignoring `enabled_transforms` and `source_condition` (cannot be combined with `--transform-category`) |
| `--transform-category` | Enable transforms by category; repeatable |
| `--transform-list` | List transform categories and exit |

### Performance

| Option | Description |
|--------|-------------|
| `--performance-json` | Report [scan status](#exit-codes), stage timings, kernel, prefilter use per file and sampled memory as JSON |
| `--flatten-backend` | `auto` (default): compiled kernel if current, else Python; `python`; `cython`: stop when the compiled kernel cannot be used |
| `--rule-prefilter` | [Literal prefilter](Internals.md#literal-prefilter): `auto` (default), `literal` (always build it) or `off` |
| `--build-rule-cache` | Fill the rule cache (below) and exit, for the bundled rulesets or those given with `-r`, `-p` or `-Y` |
| `--working-db` | `memory` (default) or `disk`: keep working databases in temporary files. Unrelated to `--dbfile` |
| `--working-db-dir` | Existing directory for those files, and for `--timeline -` spool files (default: the system temporary directory) |
| `--sqlite-cache-mib` | Page cache per on-disk working database, in MiB (default 64) |

The report's `status` is `complete`, `partial`, `failed` or `interrupted`. In parallel runs its
stage times are summed across workers and can exceed the wall-clock time.

**Rule cache.** Zircolite analyses each ruleset's SQL once and keeps the result in your
[cache directory](Internals.md#analysis-cache). Binaries and the Docker image ship with the
bundled rulesets analysed. After a source install, `--build-rule-cache` prepares them before the
first run, which otherwise takes about 2 seconds longer; `-U` refreshes them.
`ZIRCOLITE_CACHE_DIR` moves the cache and `ZIRCOLITE_NO_CACHE=1` turns it off, along with the
[viewer files](Internals.md#wrapping-for-file) `--package` keeps there.

### General

| Option | Description |
|--------|-------------|
| `-Y`, `--yaml-config` | [Run configuration](#yaml-configuration) file |
| `--generate-config` | Write a commented run configuration and exit |
| `-U`, `--update-rules` | [Update the rulesets](#rulesets-and-rules) in `rules/` |
| `-q`, `--quiet` | Final results, warnings and errors |
| `--full-file-list` | [List every file](#terminal) after the scan, not only the five with the most detections |
| `--debug` | Debug detail, written to the log file |
| `-v`, `--version` | Print the version |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | The command finished. A scan can be complete or partial, with or without detections |
| `1` | The operation failed, for example because no files matched or a rule test failed |
| `2` | Invalid arguments, such as conflicting flags or an omitted `--events` when a scan needs input |
| `130` | Interrupted with `Ctrl+C` |

**For automation**, check both the exit code and the top-level `status` in a fresh
[performance report](#performance). A truncated log or a ruleset that failed to load
alongside a valid one can leave the scan `partial` with exit code `0`.

This example uses `jq` and writes the report outside the input directory.

```shell
python3 zircolite.py -e logs/ --performance-json run.json &&
  jq -e '.status == "complete"' run.json
```

Check the console warnings and [troubleshooting guide](#troubleshooting) if the scan
fails or reports partial results.
