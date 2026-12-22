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

```
Zircolite-<version>-<target>/
├── Zircolite                         Zircolite.exe on Windows
├── _internal/                        Python, the libraries, built-in copies of the directories below and the pre-generated rule cache
├── config/  rules/  templates/  gui/viewer/     editable; they override the built-in copies
└── docs/  pics/  README.md  LICENSE  THIRD_PARTY_LICENSES
```

> [!IMPORTANT]
> Keep the directory whole: the executable cannot run without `_internal/`.

- **Run it from anywhere.** Relative paths to shipped files (`rules/…`, `templates/…`,
  `config/…`) resolve against the working directory first, then against the package.
  Zircolite warns when a default you did not name (the `-c` config, the default ruleset,
  the timeline configuration, or the template behind `--timesketch` or
  `--navigator-output`) comes from the working directory, where a stray copy would
  otherwise change mappings, rules or output silently.
  Naming the file yourself silences the warning.
- **Pre-generated rule cache.** `_internal/cache/` ships with the SQL analysis of every
  bundled ruleset already computed, so the first scan avoids paying that startup cost even
  when the package directory is mounted read-only.
- **Updating rules.** `-U` writes to the `rules/` beside the executable, or to `./rules`,
  with a warning, when that directory is read-only. It never writes into `_internal/`, and
  it refreshes the user's rule analysis cache automatically after updating.
- **Pipelines.** A binary applies only the pipelines it was built with (`-pl` lists them).
- **Provenance.** Every archive has a build provenance attestation, which the
  [GitHub CLI](https://cli.github.com/) verifies:
  `gh attestation verify Zircolite-<version>-<target>.zip --repo wagga40/Zircolite`.

### Docker

The [wagga40/zircolite](https://hub.docker.com/r/wagga40/zircolite) image carries every
dependency and the rulesets `-U` installed when it was built. It is not rebuilt for every
ruleset update. Mount the logs read-only and a results folder writable, using absolute
host paths.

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

- Put your own rules in a mounted directory: `--ruleset /case/input/my_rules.yml`.
- Outputs that go to the working directory by default, such as `--package`, `--timeline`
  or `--keepflat`, disappear with the container: name a place under `/case/output`, as in
  `--package-dir /case/output`, `--timeline /case/output/timeline.csv` or
  `--keepflat /case/output/flattened.jsonl`.
- Every bundled rule is [analysed](Internals.md#rule-execution) when the image is built
  (via `--build-rule-cache`), which saves each run about 2 seconds with the default
  ruleset. Your own rules are analysed on every run, unless a named volume keeps the result
  (`-v zircolite-cache:/opt/zircolite/cache`, which needs the image's own user, so not
  `--user`) or a derived image runs `--build-rule-cache -r …` when built.
- Build the image yourself with `docker build . -t <name>` or `task docker-build`.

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

- **Name the interpreter.** PDM and uv may otherwise pick an unsupported Python 3.15
  or free-threaded build (`+gil` excludes the latter) without wheels for all dependencies.
- **Try the [sample scan](#basic-usage)** with `pdm run` or `uv run`. In an activated
  environment, `python3 -m zircolite` works from any directory.
- **The `dev` group** holds the tests, the linters and PyInstaller.
- **[Poetry](https://python-poetry.org/) 2.2+** works too: `poetry install` (add
  `--without dev` to leave the group out), then `poetry run python3 zircolite.py …`.
- **Pre-generate the rule cache** after installing with `python3 zircolite.py --build-rule-cache`
  (or `-U`, which refreshes the cache automatically) to skip the first-run analysis cost.
- **Windows ARM64** has no `evtx` package on PyPI; see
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

- **Check the Files count.** Zircolite [detects one format](#automatic-log-type-detection)
  per run. In a directory with EVTX and JSON lines, the default scan picks EVTX. Run
  again with `--json-input` for JSON lines. Give each run its own `-o` output path.
  [File filters](Advanced.md#file-filters) narrow the recursive search for
  [matching extensions](#input-formats-1), including [archives](#compressed-and-archived-logs).
- **Choose rules.** The default is `rules/rules_windows_merged.json`. Repeat `--ruleset`
  (`-r`) to combine [compiled JSON and native Sigma YAML](#rulesets-and-rules),
  for example `-r rules/rules_windows_merged.json -r schtasks.yml`.
- **Find results.** The working directory holds `zircolite.log` and `detected_events.json`
  (`detected_events.csv` with `--csv`). `--nolog` suppresses both files. Read-only commands
  (`--version`, `--transform-list`, `--pipeline-list`) skip creating `zircolite.log` unless
  `-l` is passed for the listing flags.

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

Rulesets carry every level; `--min-level medium` (or `high`, …) loads only the rules at
that level and above, and [`--rule-status` and the tag options](Advanced.md#rule-selection)
narrow them further. Every file keeps its source's licence, with the texts in
`rules/licenses/` (and in a release archive's `THIRD_PARTY_LICENSES`). The rules repository
documents [how each ruleset is built](https://github.com/wagga40/Zircolite-Rules-v2/blob/main/docs/rulesets.md).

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
`Converted 245 rules (3 invalid skipped, 2 failed)`. A file that cannot be read as Sigma
is named, and so are the rules that could not be converted, in a warning that `-q` keeps
(`--debug` writes the error to the log file). The rest of the directory still converts.
`-sr`/`--save-ruleset` saves the converted ruleset as JSON.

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
unknown name exits `2` before any rule is converted. Add others with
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
- **Cross-file correlations.** Auto mode [combines log files](Advanced.md#automatic-processing-optimization)
  when a correlation rule is loaded. With `--no-auto-mode`, add `--unified-db` or each
  rule sees only one file at a time. Saved databases (`--db-input`) always run separately.
  Loading a correlation rule disables the [event filter](Advanced.md#early-event-filtering).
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
- **Reserved name.** A mapping, alias or transform `alias_name` named `_sigma_fulltext`
  stops the run while capture is on (even if the transform is disabled). A source field of
  that name does not: its event is kept, and keyword rules still read its value.

### Why you should build your own rulesets

The default rulesets convert SigmaHQ's Windows and Linux rules (`rules`,
`rules-emerging-threats` and `rules-threat-hunting`) without filtering for your
environment, so some rules will be noisy or slow on your data. Review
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

The PowerShell rule passes both checks. Zircolite skips the three rules without cases.
At least one supplied `true_positive` event must match, and no `true_negative` event may
match. An empty list skips that check. Numeric comparisons use the same types as a scan.
Zircolite exits `1` for a failed case or unknown rule and `0` on success.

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
| CSV | The `.csv` or `.tsv` extension, or one delimiter used alike on the first lines; `Channel` and `EventID` headers mark Windows events | Detected |
| Other JSON, JSON lines or XML | Field scan with a regex fallback | Detected |

Compressed and archived files are opened first, and their content is detected. For a
directory, Zircolite looks for `.evtx` files and, finding none, samples the directory and
rescans with the detected extension; `--fileext` and `--file-pattern` always win. A format
flag (`--json-input`, `--xml-input`, …) skips detection.

### Timestamp detection

For recognised sources, Zircolite uses the field in the [table above](#automatic-log-type-detection).
For other logs it looks for a known name in `timestamp_detection.detection_fields`,
then scores fields by name and value, then looks for a whole value that matches a
timestamp pattern. A date inside free text does not count.

A detected name goes through `mappings` (`mappings: {timestamp: SystemTime}` makes it use
the `SystemTime` column); without a mapping, non-alphanumeric characters are dropped, so
`@timestamp` becomes `timestamp`. To choose it yourself, give `--timefield` the column name
**after field mappings**.

For example, Zircolite recognises the sample JSON as Sysmon and selects `UtcTime`, but
the four events only have `SystemTime`. Use that field to populate all four timeline
timestamps.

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

The password of an encrypted archive comes from `--ask-archive-password` (a prompt that
does not echo) or `--archive-password`, otherwise from the `ZIRCOLITE_ARCHIVE_PASSWORD`
environment variable, which suits unattended runs. A missing or wrong password is reported,
never guessed at. Met while the format is detected (on the first files of the input, when
no format flag is given), it stops the run with exit `1`; an archive that fails on its
password later is reported and leaves the run partial.

> [!WARNING]
> Avoid `--archive-password` on shared hosts: other local users can read a running
> process's command line.

### SQLite database files

`--dbfile` saves the events that passed the initial scan's filters. Use `--no-event-filter`
when saving a database for **different rules**. Otherwise the first ruleset can discard
events that later rules need. File selection and time bounds still apply.

```shell
python3 zircolite.py --events logs/ --unified-db --no-event-filter --dbfile output.db
python3 zircolite.py --events output.db --db-input -r rules/rules_windows_all.json -o replay.json
```

`--db-input` skips parsing and flattening. To recover omitted events, scan the original
logs again. For [keyword rules](#keyword-search), load a keyword rule during the initial
scan so the database also contains the original values.

- `--dbfile` works with both in-memory and on-disk working databases (`--working-db disk`).
  Zircolite refuses to overwrite an existing database.
- A unified run writes one database at the exact path you give.
- Per-file mode names each database after its input, even for one file.
  `--dbfile save.db` over `a.json` and `b.json` writes `save_a.json.db` and
  `save_b.json.db`, and inputs sharing a name get numbered. Several files then need
  `--no-parallel`, since parallel workers cannot share a file. Every derived name is checked
  for existing files before processing starts. Point `--db-input` at the directory to run
  the rules over all of them.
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

During a scan, one live line shows the current file, step and progress, with a percentage
once the total is known; a parallel run adds a row per busy worker. A redirected stream
receives the results and log messages. With `--timeline -`, all of it goes to stderr and
stdout carries the JSON lines.

The detection table orders rules by severity, then by match count. On terminals up to
80 columns wide, ATT&CK technique IDs sit beneath the rule title.

Before the Summary, a per-file, parallel or multi-database run over several files lists the
five files with the most detections, with their event and detection counts, and the number
of files left out. `--full-file-list` (or `output.full_file_list: true`) lists every file,
including those without detections. (Unified-DB runs combine all inputs into one database and
do not print a per-file list.)

Check **Status**, **Files** and **Events** in the **Summary** before interpreting the
detections. For the [sample scan](#basic-usage), expect these lines.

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
- **No detections** means a completed scan found no matches. An all-events timeline
  with an empty rule selection says **No rules evaluated**.
- **Scan partial** means some results may be missing. Check the warnings for affected
  files or rules.

`-q` hides routine progress and keeps the summary, warnings and errors.
`--performance-json FILE` saves the [scan status](#exit-codes) and measurements.

### CSV detection output

`--csv` writes one flat table: the event fields plus `rule_title`, `rule_description`,
`rule_level` and `rule_count`, without `row_id`. Correlation alerts add their own columns,
with nested values as JSON text. `--csv` accepts a single ruleset and cannot be combined
with templates (`--template`, `--timesketch`, `--navigator-output`).

- Fields that differ only by case (Sysmon's `ProcessId`, the Windows Filtering Platform's
  `ProcessID`) get one column each, and each row fills the one its event used.
- Newlines inside a value become spaces, and a value starting with `=`, `+`, `-`, `@` or a
  tab gets a leading `'`, so it cannot run as a spreadsheet formula. Use JSON for exact
  values.
- With several files, rows wait until every column is known, because the header must cover
  them all.

### Timeline

`--timeline` writes every ingested event in time order, one row each, whether or not a rule
matched it, plus one row per correlation alert. `--timeline-scope detections`
(`output.timeline_scope: detections` in a run configuration) writes one row per detection
instead.

```shell
python3 zircolite.py -e logs/ --timeline                    # timeline.csv
python3 zircolite.py -e logs/ --timeline case.jsonl --timeline-profile full
python3 zircolite.py -e logs/ --timeline detections.csv --timeline-scope detections
python3 zircolite.py -e logs/ --timeline - | jq 'select(.Level == "high")'
```

- **Format.** The name decides: CSV for `.csv`, JSON lines for `.jsonl` and `.ndjson`. With
  `-`, JSON lines go to stdout and everything else Zircolite prints goes to stderr. The CSV
  uses commas and defuses formulas as the [CSV detection output](#csv-detection-output)
  does; JSON lines keep each value's type. A missing value is `-` in the CSV, `null` in
  JSON.
- **Time zone.** Timestamps are in UTC unless `--timezone` names another zone: `local`, the
  machine's own; an offset such as `+05:30`; or a name such as `Europe/Paris`, whose offset
  follows daylight saving at each instant. Only the text changes, never the order. Names
  come from the system's time zone database, or on Windows, which has none, from the
  `tzdata` package that installs and binaries carry.

| Profile | Columns |
|---------|---------|
| `minimal` | `Timestamp`, `Computer`, `Channel`, `EventID`, `Level`, `RuleTitle`, `Details` |
| `standard` (default) | `minimal`, plus `RecordID`, `ExtraFields`, `RuleID`, `Tactics`, `Techniques`, `SourceFile` |
| `full` | `standard` with `AllFields`, every field of the event, instead of `ExtraFields` |

`Details` sums the event up as `Name: value ¦ Name: value`: the fields that say what
happened, with what some values mean (`LogonType: 3 (Network)`), and `ExtraFields` holds
the rest. A correlation alert's `Details` gives its event count, its group and its metric.
`Tactics` and `Techniques` come from the rule's ATT&CK tags; `SourceFile` names the log
file.

`config/timeline.yaml` holds the profiles, the fields `Computer`, `Channel`, `EventID` and
`RecordID` read from (auditd's `type` stands in for `EventID`), and the `Details` settings.
To change them, add a profile, or show an event field as a column of its own (`%Field%`),
point `--timeline-config` at a copy:
[Advanced → Timeline Details and value maps](Advanced.md#timeline-details-and-value-maps).
The Summary reports **Timeline span** for either scope when timestamps parse.

#### All-events timeline

The default scope, `all`, lists every record ingested, on any channel: the
[event filter](Advanced.md#early-event-filtering) is off. File selection and
`--after`/`--before` still apply; with a time bound, large EVTX files are read whole rather
than in [slices](Internals.md#slices-of-large-evtx-files). From a saved database, the
timeline covers the rows of its `logs` table. A record collected twice gets two rows, each
with its own source reference, even when the copies share a file name in different
directories.

Each profile gains `RowType`, `EventTitle` and `MatchCount` (and `Matches` in JSON lines);
`standard` and `full` also gain the source and correlation columns:

| Column | How to read it |
|--------|----------------|
| `RowType` | `event` for a source record, `correlation` for an alert, at the time it fired. Filter to `event` to count records |
| `EventTitle`, `Details` | The kind of activity and the fields that describe it: a PowerShell script-block record shows its script text even without a detection. The title comes from the event's [layout](Advanced.md#timeline-details-and-value-maps), or else from its provider, channel, ID or type |
| `MatchCount`, `Level` | How many distinct rules matched the event directly, and the highest severity among them. An informational match counts as one; zero means no match under the selected rules and limits |
| `RuleTitle`, `RuleID`, `Matches` | The matching rules, highest severity first. In JSON lines, `Matches` holds their metadata as objects |
| `SourceFile`, `OriginalLogfile`, `EventRef` | The input, the file name the event recorded when it has one, and the event's reference within this export. For a database input, `SourceFile` is the database. A correlation takes the file of its first resolved evidence, and leaves `SourceFile` empty when a unified run over several files resolves none |
| `EvidenceRefs`, `EventCount`, `GroupKeys`, `WindowStart`, `WindowEnd` | For a correlation: the references of its evidence events, in order, how many events support it, its group and its window. An event can be evidence whatever its own `MatchCount` |

To investigate a detection, find its host and time, filter to that host, and read the
`event` rows around it: those without a match show the logons, process starts and script
blocks that surround it. `--timeline-profile full` with JSON lines gives every field of
each event. Records whose time is missing or malformed come last, and the console reports
the event, match and correlation counts separately.

Timesketch reads both timelines: see
[Advanced → Importing a Zircolite timeline into Timesketch](Advanced.md#importing-a-zircolite-timeline-into-timesketch).

#### Detection timeline

![A live Security.evtx and its shadow copy each give detection rows; each part sorts its rows, the main process merges them in time order and drops the rows that repeat a record for the same rule; --timezone changes only how the timestamps are written](pics/timeline-merge.svg)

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
  from; two rules matching one record stay two rows. An event without a record ID is a copy
  only when it comes from a file of another name, since one log can hold identical lines;
  the file holding it most often keeps its rows. The summary counts the rows dropped, and
  `--keep-duplicates` keeps them.
- **With other options (both scopes).** `-n` does not stop the timeline. `--limit` drops a
  rule's results before the timeline sees them, per database as always (in `all` scope,
  `event` rows remain without that rule's match annotation). After `Ctrl+C` the timeline holds
  the rows written so far.

### Rule performance profiling

`--profile-rules` times every rule and prints the 20 slowest, highlighting those at or above
100 ms and 500 ms. Parallel processing is disabled while profiling so that the timings
compare; in unified mode (including when auto mode selects it), timings reflect the
combined database. Skip what is too slow with `--rulefilter`.

### Templates, the Viewer and saved data

- `--template` reshapes detections for Splunk, Elastic, Timesketch, SARIF and others; see
  [Advanced → Templating](Advanced.md#templating-and-formatting).
- `--package` writes every event and detection into one zip that opens offline in a
  browser; see [Zircolite Viewer](Viewer.md).
- `--dbfile` keeps the SQLite database, to query later or re-run rules with `--db-input`
  ([SQLite database files](#sqlite-database-files)).
- `--keepflat` saves the flattened events as JSON lines, in `flattened_events_<RAND>.json`
  or in the file you name (`--keepflat flat.jsonl`; `output.keep_flat` takes `true` or a
  file name). The file must not be an input, a ruleset or another output, nor sit inside
  the input directory, where a later run would read it as events.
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

- **Mappings** rename a field and drop the original name. This is how nested paths become
  simple column names.
- **Aliases** copy a field and keep the original. They apply to raw and mapped names, not to
  fields made by splitting. The shipped file defines none.
- **One value per column.** When two fields of an event land in the same column, the order of
  the event's keys decides which value is kept. An unmapped nested field is stored under its
  last key, and column names ignore case, so `file.name` left unmapped would share `Name`
  with `winlog.event_data.Name`. The shipped ECS mappings give each value its own column:
  `file.path` → `TargetFileName` (spelled as in EVTX), `file.name` → `EcsFileName`,
  `file.directory` → `EcsFileDirectory`, `dns.question.name` → `QueryName`,
  `dns.question.registered_domain` → `EcsDnsRegisteredDomain`. A record that carries only a
  file name or a registered domain leaves `TargetFileName` or `QueryName` empty, so rules on
  those fields do not see it.
- **Empty values are kept.** An event with `"ParentCommandLine": ""`, or an empty `<Data>`
  element in EVTX and XML, stores an empty string: `ParentCommandLine: ''` and
  `ParentCommandLine|exists: true` match it, and `ParentCommandLine: null` matches only
  events without the field. A JSON `null` is stored as absent, as is an empty
  [CSV](#csv) cell, and `exists` cannot tell either from a missing field.
- **`useless: [""]`** makes empty fields absent again. Zircolite then warns about the loaded
  rules that test for `''` or use `exists`: such a test no longer matches an empty field,
  and a filter on `''` no longer excludes one. `--debug` lists those rules in the log file.
  A saved database keeps what the run that built it stored, so `useless` does not apply to
  database input.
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

`--generate-config` writes the same annotated defaults as `config/zircolite_example.yaml`.
It refuses to overwrite an existing file or follow a symlink. The generator leaves
`output.file`, `processing.time_field` and `rules.timestamp_format` commented out because
setting them explicitly changes how Zircolite chooses defaults.

- `input.format` accepts `evtx`, `json`, `json_array`, `xml`, `csv`, `sysmon_linux`,
  `auditd`, `evtxtract` and `sqlite` (`-D`).
- Quote `rule_prefilter: 'off'`: YAML reads a bare `off` as `false`.
- `parallel.min_workers` (default 1) and `parallel.adaptive` (default `true`) exist only in
  the file.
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
| `--package-explore-index` | Build a viewer package with an extra chronological index for Explore and host, channel or EventID filters (implies `--package`) |

### Processing

| Option | Description |
|--------|-------------|
| `-c`, `--config` | Field configuration file, YAML or JSON (default `config/config.yaml`) |
| `-LE`, `--logs-encoding` | Encoding of text-based inputs: Sysmon for Linux, Auditd, EVTXtract, CSV |
| `--timefield` | Timestamp column. Unset, it is detected, falling back to `SystemTime` |
| `--strict` | Stop at the first malformed EVTX record or chunk instead of skipping it; disables parallel processing |
| `--unified-db` | One database for all files, as cross-file correlation needs |
| `--no-auto-mode` | Disable [automatic mode selection](Advanced.md#automatic-processing-optimization). Use `--unified-db` to correlate across files |
| `-P`, `--no-parallel` | Process files one at a time, and a large EVTX file whole rather than in [slices](Advanced.md#automatic-processing-optimization); `--package` also copies each database's events in one process |
| `-w`, `--parallel-workers` | Maximum worker count (default: auto); also caps the processes `--package` copies one database's events with ([details](Internals.md#package-pipeline)) |
| `--executor` | Worker type: `auto` (default), `thread` or `process` |
| `--slice-size` | How much of a large EVTX file one [slice](Advanced.md#automatic-processing-optimization) spans, in MiB: `auto` (default: 128, or less for a small input or little memory per core) or a number |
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
| `--rule-prefilter` | [Literal prefilter](Internals.md#rule-execution): `auto` (default), `literal` (always build it) or `off` |
| `--build-rule-cache` | Pre-generate the [rule SQL analysis cache](Internals.md#rule-execution) and exit (all bundled JSON rulesets by default, or the rulesets given via `-r` / `-p` / `-Y`) |
| `--working-db` | `memory` (default) or `disk`: keep working databases in temporary files. Unrelated to `--dbfile` |
| `--working-db-dir` | Existing directory for those files, and for `--timeline -` spool files (default: the system temporary directory) |
| `--sqlite-cache-mib` | Page cache per on-disk working database, in MiB (default 64) |

The performance report's `status` is `complete`, `partial`, `failed` or `interrupted`. In
parallel runs its stage times are summed across workers and can exceed the wall-clock time.
Each ruleset's SQL analysis is [cached between runs](Internals.md#rule-execution):
`ZIRCOLITE_CACHE_DIR` moves the cache and `ZIRCOLITE_NO_CACHE=1` turns it off.
The same variables govern the [viewer-asset cache](Viewer.md#making-a-package) of `--package`.

### General

| Option | Description |
|--------|-------------|
| `-Y`, `--yaml-config` | [Run configuration](#yaml-configuration) file |
| `--generate-config` | Write a commented run configuration and exit |
| `-U`, `--update-rules` | Update the rulesets in `rules/` and refresh the rule SQL analysis cache |
| `-q`, `--quiet` | Final results, warnings and errors |
| `--full-file-list` | After a per-file, parallel or multi-database run, [list every file](#terminal), not only the five with the most detections |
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
