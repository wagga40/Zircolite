# Command-line options

Every option, by topic. `python3 zircolite.py -h` prints the same list. Most options also have a
key in the [YAML run configuration](Usage.md#yaml-configuration), which names those that do not.

[Input](#input-files-and-filtering) · [Formats](#input-formats) · [Rules](#rules-and-rulesets) ·
[Output](#output) · [Timeline](#timeline-options) · [Templates and Viewer](#templates-and-the-viewer) ·
[Processing](#processing) · [Performance](#performance) · [General](#general) ·
[Exit codes](#exit-codes) · [Older spellings](#older-spellings)

## Input files and filtering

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

## Input formats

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

## Rules and rulesets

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
| `--test-rules` | Run [rule tests](Usage.md#rule-testing) from a JSON file and exit |

## Output

| Option | Description |
|--------|-------------|
| `-o`, `--outfile` | Detections file (default `detected_events.json`, or `.csv` with `--csv`) |
| `--csv` | Write detections as CSV; one ruleset only, cannot be combined with templates |
| `--csv-delimiter` | CSV delimiter, one character (default `;`) |
| `-L`, `--limit` | Drop the results of any rule matching more than this many events (alerts, for a correlation), counted per database; `-1` disables it |
| `--keepflat` | Save the flattened events as JSON lines, to `flattened_events_<RAND>.json` or to the file named after it |
| `-d`, `--dbfile` | Save ingested events to [SQLite](Usage.md#sqlite-database-files) |
| `-l`, `--logfile` | Log file name (default `zircolite.log`) |
| `-n`, `--nolog` | Write neither the log file nor the detections file. Outputs asked for by name (`--template`, `--dbfile`, `--keepflat`, `--package`, `--timeline`, `--performance-json`) are still written |
| `--profile-rules` | Time each rule and print a report; disables parallel processing |

## Timeline options

| Option | Description |
|--------|-------------|
| `--timeline` | Write a [timeline](Usage.md#timeline) as CSV, JSON lines for `.jsonl` and `.ndjson`, or JSON lines on stdout for `-` (default name `timeline.csv`) |
| `--timeline-scope` | `all` (default): every ingested record and correlation alert. `detections`: one row per detection |
| `--timeline-profile` | Columns: `minimal`, `standard` (default), `full`, or a profile of the timeline configuration |
| `--timeline-config` | Timeline configuration (default `config/timeline.yaml`) |
| `--keep-duplicates` | Keep duplicate rows in `detections` scope. The default scope always does |
| `--timezone` | Time zone of the timestamps: `UTC` (default), `local`, an offset such as `+02:00`, or a name such as `Europe/Paris` |

Typed without `--timeline`, the other timeline options stop the run. In a run configuration they are
settings for the runs that write one.

## Templates and the Viewer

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

## Processing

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

## Performance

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

## General

| Option | Description |
|--------|-------------|
| `-Y`, `--yaml-config` | [Run configuration](Usage.md#yaml-configuration) file |
| `--generate-config` | Write a commented run configuration and exit |
| `-U`, `--update-rules` | [Update the rulesets](Usage.md#rulesets-and-rules) in `rules/` |
| `-q`, `--quiet` | Final results, warnings and errors |
| `--full-file-list` | [List every file](Usage.md#terminal) after the scan, not only the five with the most detections |
| `--debug` | Debug detail, written to the log file |
| `-v`, `--version` | Print the version |

## Exit codes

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

Check the console warnings and [troubleshooting guide](Usage.md#troubleshooting) if the scan
fails or reports partial results.

## Older spellings

Kept for compatibility:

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
