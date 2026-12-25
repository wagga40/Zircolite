# Zircolite tools

Scripts for packaging, benchmarking, Sigma regression tests and the docs pictures and tour.

`tests/test_tools.py` runs the benchmark and regression tools over tracked fixtures.
Release-script unit tests use temporary checkouts; end-to-end validation requires a PyInstaller build or a Windows
ARM64 host. `process_tree.py` is a shared helper, not a script: it enumerates a process's
descendants for `throughput-benchmark.py` and `tests/test_frozen_binary.py`.

## package-release.py

Turns the PyInstaller onedir build in `dist/Zircolite/` into a release archive. It needs
the standard library, plus `packaging` to evaluate environment markers while it gathers
the licences. PyInstaller depends on `packaging`, so any environment that can build the
binary has it.

```sh
pdm run pyinstaller --noconfirm Zircolite.spec
ZIRCOLITE_TARGET=macos-arm64 pdm run python tools/package-release.py
```

`ZIRCOLITE_TARGET` is required and must be one of `linux-x64`, `linux-arm64`,
`macos-arm64`, `windows-x64` or `windows-arm64`. The script stages
`dist/Zircolite-<version>-<target>/`, which holds:

- the onedir build: the executable (`Zircolite`, or `Zircolite.exe` on Windows) and
  `_internal/`;
- editable copies of `config/`, `rules/`, `templates/` and `gui/viewer/`, which the binary uses
  in preference to its bundled copies;
- `docs/`, `pics/`, `README.md` and `LICENSE`;
- a generated `THIRD_PARTY_LICENSES`.

It then writes `dist/Zircolite-<version>-<target>.zip` and prints the archive's path,
which is all it writes to stdout. For the Linux and macOS targets every entry is recorded
as made on Unix, with its mode, so `unzip` and Archive Utility restore it; the executable
is always marked executable, and symlinks in the build are stored as symlinks. Entries
are sorted, and `SOURCE_DATE_EPOCH` caps the timestamps when it is set.
The version comes from `zircolite/__init__.py`, read as text rather than imported.

`THIRD_PARTY_LICENSES` is built from the environment the binary was built in. It covers:

- the interpreter's licence (`LICENSE.txt` beside the standard library);
- on Linux and macOS targets, the native libraries the interpreter is built with
  (OpenSSL, libffi, mpdecimal, liblzma, bzip2, zstd, Expat, zlib, SQLite, libedit,
  ncurses, libuuid), from `tools/licenses/python-runtime-libraries.txt`, since only
  the Windows `LICENSE.txt` carries their notices;
- PyInstaller, whose licence carries the bootloader exception, and
  pyinstaller-hooks-contrib, whose runtime hooks are in the executable;
- every distribution in the runtime dependency closure of the installed `Zircolite`
  project. It follows `Requires-Dist`, evaluates environment markers for the running
  interpreter with `packaging` and ignores extras nobody requested;
- one section per rules source, from `rules/release-manifest.json`: the source's
  repository and revision, the files in `rules/` holding its rules and the licence
  text `-U` installed in `rules/licenses/`, then the Detection Rule License when a
  source uses it. A file the manifest does not list, a missing manifest or a missing
  licence text fails packaging, since nothing would say which licence covers it.

A distribution's licence files are the ones in its own `.dist-info`: those listed in
`License-File`, anything under `licenses/`, and files named `LICENSE*`, `LICENCE*`,
`COPYING*`, `NOTICE*` or `AUTHORS*`. A distribution that ships none falls back to
`tools/licenses/<name>.txt`. evtx is the only one today.

The script fails, and writes nothing, when:

- `dist/Zircolite/` or its executable is missing, or the build is not a onedir build
  (no `_internal/`);
- anything it copies from the checkout (`config/`, `rules/`, `templates/`, `gui/viewer/`,
  `docs/`, `pics/`, `README.md`, `LICENSE`) is or contains a symlink. Only a Windows
  archive cannot hold one, but the check runs for every target so that the linux-x64
  canary build catches it. Symlinks inside the onedir build are kept in the Linux and
  macOS archives, and fail a Windows target;
- a required distribution is not installed. The only exception is jq on
  `windows-arm64`; see below;
- a distribution has no licence text and nothing is vendored for it;
- `gui/viewer/viewer.json` or `gui/viewer/THIRD_PARTY_NOTICES.txt` is missing, or
  either `rules/` or `dist/Zircolite/_internal/rules/` contains a file unlisted in
  `release-manifest.json`;
- the interpreter's licence, the PyInstaller licence, the rules licence or, for a Linux
  or macOS target, `python-runtime-libraries.txt` cannot be found.

To take in a new dependency that ships no licence file, add its published text to
`tools/licenses/` under its normalised name (lower case, runs of `-_.` replaced by `-`).

```sh
pdm run python tools/package-release.py --check-tag v1.2.3
```

`--check-tag` only checks a release tag. The tag must be `v` followed by the version,
and that version must match `__version__` in `zircolite/__init__.py`, the `[project]`
version in `pyproject.toml`, and what the built executable prints for `--version`. On
a mismatch, the script lists every source that disagrees and exits 1.

`--root DIR` points either mode at another checkout, which must contain `dist/Zircolite`
and the assets. The tests use it; releases do not.

`tools/licenses/` holds the vendored texts:

- `evtx.txt`: the evtx wheel has no licence file. pyevtx-rs declares MIT/Apache-2.0;
  the text is the evtx crate's `LICENSE-MIT` plus the Apache-2.0 notice.
- `DRL-1.1.txt`: the [Detection Rule License](https://github.com/SigmaHQ/Detection-Rule-License)
  that SigmaHQ publishes its rules under, copied verbatim. SigmaHQ's own licence file,
  which `-U` installs, only links to it.
- `python-runtime-libraries.txt`: the licence texts of the native libraries in the
  Linux and macOS interpreters, each copied from its upstream source, which heads its
  section. The list follows python-build-standalone's `pythonbuild/downloads.json` and
  the python.org macOS installer's `Mac/BuildScript/build-installer.py`; check both
  when the interpreter version changes.

## install-win-arm64.py

Installs the development environment on Windows on ARM64. `pdm install` cannot do it
there: evtx has no `win_arm64` wheel, and jq does not build on that platform.

```sh
uvx maturin build --release   # in a pyevtx-rs checkout at the tag the lock pins
python tools/install-win-arm64.py --wheels <directory holding the evtx wheel>
```

Run it from the Python that should host the environment, with `pdm` and `uv` on `PATH`.
It runs, and prints, these steps:

1. `pdm export -G dev -o dist/reqs.txt`, then removes the `evtx` and `jq` requirements
   and their hash lines, and checks that `--wheels` holds a single `evtx-*.whl` matching
   the version pinned in the lock. It stops if either package is missing from the export
   or if the wheel version disagrees.
2. `uv venv --clear .venv --python <this interpreter>`. An existing `.venv` is replaced.
3. `uv pip install --no-config --no-deps --python .venv -r dist/reqs.txt`.
4. `uv pip install --no-config --no-deps --python .venv <evtx wheel>`.
5. `uv pip install --no-config --no-deps --python .venv -e .`. The editable install
   compiles the flattening kernel in place, where `Zircolite.spec` finds it. Set
   `ZIRCOLITE_REQUIRE_NATIVE=1` to make a failed compile fail the step.
6. `pdm use -f .venv`, so later `pdm run` commands use this environment.

`--no-deps` stops uv from resolving jq back in. `--no-config` stops the project's
`[tool.uv] exclude-newer` from rejecting versions the lock already pins. Leaving jq out
is safe: pySigma imports it only in its jq transformation, which Zircolite never uses.
The same reason lets `package-release.py` accept its absence on `windows-arm64`.

## throughput-benchmark.py

Compares complete CLI runs -- process startup, ingestion, indexing, rule execution,
output and cleanup -- and rejects any pass whose detection multiset (rule identity,
event contents, duplicate counts) differs from the first variant. Runs are
interleaved; input generation and verification happen outside the timed region.
Each run's `--performance-json` report is embedded, so stage timings, the selected
flattening backend, literal-filter counters and the resolved executor come with it.

```sh
# Real captures, several executors
pdm run python tools/throughput-benchmark.py --events /path/to/logs --ruleset rules/rules_windows_merged.json --passes 3 --modes sequential thread process --workers 4

# Generated workload, Python reference path against the defaults
pdm run python tools/throughput-benchmark.py --scenario sparse --event-count 500000 --files 4 --rule-count 32 --passes 3 --variants reference current

# Before/after: a preserved checkout against the working tree
pdm run python tools/throughput-benchmark.py --events /path/to/logs --ruleset rules/rules_windows_merged.json --variants baseline current --baseline-root /path/to/old-checkout

# Compare exports with one warmup and five measured, interleaved passes
pdm run python tools/throughput-benchmark.py --events /path/to/logs --ruleset rules/rules_windows_merged.json --variants baseline current --baseline-root /path/to/old-checkout --modes sequential --exports json csv ndjson timesketch navigator summary timeline-jsonl timeline-csv package --cache warm --warmup 1 --passes 5
```

- `--variants`: `reference` (Python flattening, literal filter off), `current` (defaults),
  `disk` (defaults with `--working-db disk`, tuned with `--sqlite-cache-mib`, default `64`),
  `baseline` (the `--baseline-root` checkout), and `python-auto`, `python-literal`,
  `cython-off`, `cython-auto`, `cython-literal` to isolate one accelerator at a time
  (`--config` selects a field-mappings file, default `config/config.yaml`).
- `--scenario`: `many-small`, `large`, `mixed`, `sparse`, `gzip`, `array`,
  `array-gzip`, `csv`, `noisy`, `transforms`, `evtx-derived`, `linux` (use
  `rules/rules_linux.json` with the last one). Generated inputs reproduce a change;
  draw conclusions from real captures. Use `--rule-count 32` or more, or automatic
  literal filtering never engages.
- A `.db` file exported with `--dbfile` can be passed as `--events` to measure the
  rule phase alone.
- `--exports` selects output modes (default: `json`). Reports include export bytes,
  record counts and normalized content fingerprints, checked across variants and
  repeats for each executor. CSV detections are compared separately from JSON;
  template and timeline runs also check their underlying JSON detections. Packages
  verify ZIP and embedded payload checksums, then compare every decoded Parquet schema
  and row, including event IDs, links and full-text values, plus manifest metadata.
  Data tables compare independently of row order; `explore.parquet` also checks row order
  via `file_row_number`. Creation time and physical Parquet encoding are excluded.
  Validation runs outside the timed region, alongside JSON detection parity.
- `--warmup` excludes initial passes from reported measurements (default: `0`).
  Use `--baseline-python /path/to/old-checkout/.venv/bin/python` when the two
  checkouts use different dependencies. Launch the harness with the candidate interpreter.
  `--cache warm` reuses isolated rule-analysis and viewer-asset caches per variant; use a warmup to
  populate it before measurement. `--cache cold` clears it before every run;
  `--cache off` disables it. These settings do not clear operating-system file caches.
- Use `--strict-parity` for two versions with the same file and slice layout. It
  compares complete JSON rule results, including metadata, row IDs, duplicate rows
  and match order, within each executor and export mode. Parallel files can finish
  in any order. CSV keeps its own comparison. The ingested, filtered and time-filtered
  event counts must also agree. Both versions must support `--performance-json`.

The report lands in a new file in the system temporary directory unless `--report`
names one. RSS is sampled every 20 ms; where child processes cannot be inspected the
report says `parent-only`, and those figures exclude worker memory. On POSIX,
`cpu_seconds` records user and system CPU time for the CLI and its waited-for
children. On other platforms it is `null`. The temporary
disk sample includes the working databases, visible temporary files and package
staging directory. Keep benchmarks
apart from builds and test runs.

## tool-benchmark.py

Times Zircolite, [Hayabusa](https://github.com/Yamato-Security/hayabusa),
[Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) and
[RSigma](https://github.com/timescale/rsigma) on the same logs. Each tool uses
its own rules. See [the benchmark](../docs/Benchmark.md) for results and caveats.

By default the script runs Zircolite and any other tools you specify. Use
`--only` to run a single tool and skip all other version checks and scans.
To reproduce the [RSigma `main` runs](../docs/Benchmark.md#two-versions-of-rsigma),
use RSigma `2359437` in `/opt/rsigma` and SigmaHQ `f76bd01` in `/opt/sigma`.
Build once, then run the benchmark on each input directory.

```sh
(cd /opt/rsigma && cargo build --locked --release -p rsigma --all-features)
pdm run python tools/tool-benchmark.py --events /path/to/evtx --only rsigma \
    --rsigma /opt/rsigma/target/release/rsigma \
    --rsigma-sigma /opt/sigma/rules \
    --rsigma-sigma /opt/sigma/rules-emerging-threats \
    --rsigma-sigma /opt/sigma/rules-threat-hunting \
    --idle-cores 1
```

To compare all four tools in a single session, omit `--only` and supply
the paths for each tool. `--baseline-root`, `--hayabusa-previous`,
`--chainsaw-previous` and `--rsigma-release` add a second version of a tool to
the same session.

```sh
pdm run python tools/tool-benchmark.py --events /path/to/evtx \
    --hayabusa /opt/hayabusa/hayabusa \
    --chainsaw /opt/chainsaw/chainsaw \
    --chainsaw-sigma /opt/sigma/rules \
    --chainsaw-sigma /opt/sigma/rules-emerging-threats \
    --chainsaw-sigma /opt/sigma/rules-threat-hunting \
    --chainsaw-rules /opt/chainsaw/rules \
    --chainsaw-mapping /opt/chainsaw/mappings/sigma-event-logs-all.yml \
    --rsigma /opt/rsigma/target/release/rsigma \
    --rsigma-sigma /opt/sigma/rules \
    --rsigma-sigma /opt/sigma/rules-emerging-threats \
    --rsigma-sigma /opt/sigma/rules-threat-hunting \
    --hayabusa-previous /opt/hayabusa-4.5.2/hayabusa \
    --chainsaw-previous /opt/chainsaw-2.18.1/chainsaw \
    --chainsaw-previous-mapping /opt/chainsaw-2.18.1/mappings/sigma-event-logs-all.yml \
    --rsigma-release /opt/rsigma-0.31.0/rsigma \
    --baseline-root /opt/zircolite-4.11.0 \
    --baseline-python /opt/zircolite-4.11.0/.venv/bin/python \
    --idle-cores 1
```

- Zircolite runs from this checkout under the current interpreter, with
  `rules/rules_windows_merged.json`. `--zircolite` names an executable instead (a
  standalone build), and `--zircolite-ruleset` another ruleset.
- `--baseline-root` names a checkout of another Zircolite version, reported as
  `zircolite-baseline`. It runs with the same ruleset, under `--baseline-python` when given,
  so each version can keep the libraries its own lock file pins.
- Hayabusa runs `dfir-timeline -w` from its own directory, so the `rules/` and `config/`
  beside the binary are the ones it loads. Update them yourself beforehand if you want
  current rules; the script never does. `--hayabusa-previous` works the same way: give both
  versions the same `rules/` to compare the engines alone.
- Chainsaw needs a mapping file and at least one of `--chainsaw-sigma` (repeatable) and
  `--chainsaw-rules`. `--chainsaw-previous` gets the same rules, with
  `--chainsaw-previous-mapping` when its release shipped another mapping file.
- RSigma needs an EVTX build with flat fields and repeated `--event` support
  (Git `main` at `5727894` or later) and at least one `--rsigma-sigma` directory. Each pass
  runs `engine eval` once for all visible EVTX files. Before timing, the script
  stages Windows detection rules and builds a pipeline from pySigma's Sysmon
  and Windows mappings. Process creation rules get separate Sysmon 1 and
  Security 4688 variants with a shared rule ID. The pipeline uses text event
  IDs for exact lookups and reads classic PowerShell data from `Data.#text`
  or `Data`. The report lists the original rule count, extra variants,
  skipped rules by reason and records processed.
- `--rsigma-release` takes an RSigma release up to 0.31.0, reported as `rsigma-release`. Those
  read one EVTX file per run and only in the nested shape of its XML, so a pass runs
  `engine eval` once per file, one after another, with the same rules and pipeline and a jq
  filter that lifts the fields. Its time adds up over the files, and its peak memory is that
  of the largest run.
- `--runs` (default 3) timed passes follow `--warmup`
  (default 1) unrecorded ones. The tools are interleaved and their order rotates every
  pass.
- `--idle-cores N` makes each run wait until the machine has used fewer than N cores for
  three seconds in a row, for a machine shared with other work. An idle Mac keeps about half
  a core busy with its own services, so 1 is a workable value there.
- A Mac left alone goes to sleep in the middle of a long session, and the timers stop with it.
  Start the script with `caffeinate -i` there.

Each pass records wall time, the peak RSS of the process tree, sampled every 20 ms by
the same code as `throughput-benchmark.py`, and the CPU time of the process tree (user
plus system, not on Windows). It also records how many cores other work kept busy during
the run: the machine's CPU time minus the run's and the script's own, which also counts
what the system does on the run's behalf, such as starting its processes. Detections and
distinct rules matched are counted after each run, outside the timed region; a tool whose
count changes between passes stops the benchmark. The JSON report also names each
tool's version, the rules it says it loaded, the Git revisions of the selected
rule and RSigma checkouts, and Zircolite's commit and ruleset SHA-256 when
included. The script prints a Markdown table and writes the JSON report to
the system temporary directory unless `--report` names a path.

## sigma-regression.py

Runs detection tests using the [Sigma repository’s regression_data](https://github.com/SigmaHQ/sigma/tree/master/regression_data). Each test case directory there contains:

- **info.yml** – rule metadata (`rule_metadata`, with `id` and `title`) and test definitions (`regression_tests_info`: path to EVTX/JSON, optional `match_count`, etc.).
- **.evtx / .json** – sample logs that should trigger the referenced rule.

The script:

1. Loads rules from the path given by `--rules` / `-r`. The type is **auto-detected**: a `.json` file (or a file whose content starts with `[`) is treated as a Zircolite JSON ruleset and used as-is; a directory is treated as Sigma YAML rules and converted with pySigma (pipelines such as `sysmon`, `windows-logsources`; rules loaded recursively from that path).
2. Discovers all test cases under the path given by `--regression-data` (recursively: every directory containing an `info.yml` is a test case).
3. For each test, resolves the data file from `info.yml`, ingests it once, runs every rule the case refers to against it, and checks the outcome against `match_count`.

### How a test is matched and judged

**Rules are matched by Sigma `id`, falling back to `title`.** Merged rulesets can contain
pipeline variants with the same ID and different title suffixes, such as `… - Generic`
and `… - Sysmon`. Title matching supports rulesets without IDs.

**Every variant a case resolves to is executed**, against a single ingest of the data
file. A positive test passes when *any* variant fires, since the sample only carries one
provider; a negative test requires all of them to stay silent. The report lists the
count each variant saw.

**A positive `match_count` is a minimum event count.** A test declaring `1` can pass with
several matching records. `match_count: 0` requires no matches. When absent, a test name
containing "negative" expects zero matches; other names expect a detection.

### Requirements

- A local clone of the [Sigma repository](https://github.com/SigmaHQ/sigma).
- Zircolite and its dependencies (including `pysigma`, `pysigma-backend-sqlite`, and pipelines such as `pysigma-pipeline-sysmon`).

### Arguments

- **`--regression-data`** (required): Path to the directory under which test cases are discovered (recursively; each directory containing an `info.yml` is a test case). Data file paths from `info.yml` are resolved relative to this path or the test case directory.
- **`--rules`** / **`-r`** (required): Path to rules; type is auto-detected. A **file** with extension `.json` or content starting with `[` is used as a Zircolite JSON ruleset. A **directory** is used as Sigma YAML rules (converted recursively).
- **`--fail-on-skip`**: Exit non-zero when any test was skipped. Without it, a run with only passing or skipped tests exits `0`.
- **`--zircolite-config`**, **`--pipeline`**, **`--verbose`**, **`--report`**, **`--report-all-event-fields`**: Optional (see `--help`).

### Usage

From the Zircolite project root:

```bash
# Sigma YAML rules (directory): auto-detected, converted with pySigma
pdm run python tools/sigma-regression.py \
  --regression-data /path/to/sigma/regression_data/rules/windows \
  -r /path/to/sigma/rules/windows

# Zircolite JSON ruleset (file): auto-detected, used as-is
pdm run python tools/sigma-regression.py \
  --regression-data /path/to/sigma/regression_data/rules/windows \
  -r rules/rules_windows_merged.json

# Optional: Zircolite config, pipelines (for Sigma YAML conversion)
pdm run python tools/sigma-regression.py \
  --regression-data /path/to/sigma/regression_data/rules/windows \
  -r /path/to/sigma/rules/windows \
  --zircolite-config config/config.yaml \
  --pipeline sysmon --pipeline windows-logsources

# Verbose output
pdm run python tools/sigma-regression.py \
  --regression-data /path/to/sigma/regression_data/rules/windows \
  -r /path/to/sigma/rules/windows --verbose

# Write a Markdown and JSON report (includes full failed-test data: SQL, YAML, events)
pdm run python tools/sigma-regression.py \
  --regression-data /path/to/sigma/regression_data/rules/windows \
  -r /path/to/sigma/rules/windows --report regression_report

# Include all event fields in the report (default: only fields referenced in the rule SQL)
pdm run python tools/sigma-regression.py \
  --regression-data /path/to/sigma/regression_data/rules/windows \
  -r /path/to/sigma/rules/windows --report regression_report --report-all-event-fields

# Treat a case the ruleset does not cover as a failure
pdm run python tools/sigma-regression.py \
  --regression-data /path/to/sigma/regression_data/rules/windows \
  -r rules/rules_windows_merged.json --fail-on-skip
```

### Output files

- **`--report PATH`**: Writes two files with **full failed-test data**:
  - **PATH.md** – Markdown: summary table, failed-tests table, then for each failed test: Rule (SQL, beautified), Rule (Sigma YAML), Events (from DB), and the count each rule variant saw. By default, events include only fields referenced in the rule SQL.
  - **PATH.json** – JSON: same summary and `failed_tests[]` with `rule_sql`, `sigma_yaml`, `events` and `variants` for each entry.
- **`--report-all-event-fields`**: Include all event fields in the report; by default only fields used in the rule SQL are included.

The fields kept in the report come from `zircolite.sqlscan.column_refs`, the same
quote-aware SQL reader the engine uses to widen the events table.

### Exit code

- `0` if all run tests passed.
- `1` if any test failed, if `--fail-on-skip` was given and any test was skipped, or if the script could not load the ruleset / find regression data.

A test is skipped when its data file is missing or no rule in the ruleset matches the
case. Skips are shown in the summary with their share of the total; pass
`--fail-on-skip` to make them fail the run.

## svg-theme-variants.py

The explainer SVGs in `docs/pics/` pick their palette with `prefers-color-scheme` inside
the file. Safari evaluates that against the system appearance rather than the page, so on
GitHub, whose theme can differ from the system's, an explainer in the README drew the wrong
palette. The README therefore shows fixed copies, `<name>-light.svg` and `<name>-dark.svg`,
through a `<picture>` with one source per theme, and GitHub picks the copy for its theme.
The docs site follows the system appearance and keeps the original.

Edit the original only, then regenerate its copies:

```sh
pdm run python tools/svg-theme-variants.py docs/pics/how-it-works.svg
```

`tests/test_tools.py` fails while a copy differs from what the script writes.

## viewer-tour/

Records the README's tour of the Zircolite Viewer, `docs/pics/viewer-tour.webp`: a
looping animated WebP of the main views, played in headless Chromium with a drawn cursor.

```sh
tools/viewer-tour/make-tour.sh <unpacked package or its .zip> gui/viewer [output.webp]
```

It needs [uv](https://docs.astral.sh/uv/), which fetches Playwright 1.62.0 (with its
Chromium) and Pillow outside the project's environment, and `img2webp` and `webpmux`
(`brew install webp`). A run takes about four minutes:

1. `record.py` copies the package to the work directory, puts the viewer build's
   `app.js`, `app.css` and `index.html` over the copy, and refuses a manifest that holds a
   local path. It then visits every view and the Run details dialog looking for the home
   directory or the user name, and plays the storyboard at 1280×800 in the light theme,
   capturing frames with the DevTools screencast plus a screenshot at the start of every
   hold. Each hold checks the page for local paths again. To check its targets quickly,
   run it directly with `--dry`, which saves one screenshot per beat instead of capturing,
   and `--only <beat,…>` for the beats after the overview:
   `uv run --no-project --with playwright==1.62.0 python -I tools/viewer-tour/record.py --package <dir> --viewer gui/viewer --out <work> --dry`.
2. `encode.py` shortens the waits for data to 0.2 s, keeps at most 15 frames a second
   (5 while the drawer scrolls), merges identical frames and encodes them losslessly. It
   writes the frame shown late in each beat, decoded back from the WebP, to `review/` in
   the work directory. It warns above 2,500,000 bytes and fails above 3,000,000.

The work directory is a new temporary one unless `TOUR_WORK` names it; neither it nor the
output path may contain a space. `TOUR_FPS`, `TOUR_MODE` (`lossless`, `lossy` or `mixed`),
`TOUR_Q` and `TOUR_METHOD` change the encoding. Lossless is the default because
most frames change little: the current tour takes 1.5 MB for 37 s. Lossy came out larger
on an earlier tour and blurred the text.

The storyboard is tied to the public
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) corpus: a rule
title, an event time and plink.exe PID 2312. Another corpus needs those targets changed in
`record.py`. Make the package from relative paths,
so no local path reaches its manifest:

```sh
mkdir tour && cd tour
ln -s /path/to/EVTX-ATTACK-SAMPLES EVTX-ATTACK-SAMPLES
ln -s /path/to/Zircolite/rules rules
mkdir pkg
pdm run python /path/to/Zircolite/zircolite.py --events EVTX-ATTACK-SAMPLES/ \
    -r rules/rules_windows_merged.json --package --package-dir pkg -o out.json
```
