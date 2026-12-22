# Internals

Zircolite flattens events into SQLite and runs Sigma rules, converted to SQL, against them.
This page explains how, why, and the limits you may notice. To *use* any of it, see
[Usage](Usage.md) and [Advanced](Advanced.md).

## Architecture

```mermaid
flowchart LR
    F["Log files"] --> P{{"Auto mode"}}
    P -->|"large EVTX"| S["EVTX slices"]
    P --> W
    S --> W["Workers: read, filter,<br/>flatten, insert"]
    W --> D[("SQLite<br/>one per part")]
    D --> C["ZircoliteCore<br/>rules as SQL"]
    C --> K["Result sinks"]
    K --> O1["Detections<br/>JSON / CSV"]
    K --> O2["Timeline"]
    K --> O3["Template exports"]
    K --> O4["Package spool<br/>→ Parquet + Viewer"]
```

A **part** is one working database: a file, an EVTX slice, or every file of a unified run.
Reading, flattening and inserting happen in one pass. The only intermediate files are
decompressed copies: 7-Zip members and compressed EVTX files go to disk first.

## Event processing pipeline

| Stage | What it does | Example |
|-------|--------------|---------|
| **1. Filter** | Skip events whose Channel, or that channel's EventID set, no rule claims | Channel/EventID check |
| **2. Flatten** | Nested → flat structure | `Event.System.Channel` → `Channel` |
| **3. Mappings** | Rename fields | `Event.EventData.CommandLine` → `CommandLine` |
| **4. Aliases** | Copy a field under a new name | `CommandLine` → `cmdline` |
| **5. Transforms** | Sandboxed Python over the value | Extract the filename from a path |
| **6. Splits** | Parse key=value strings | `"a=1,b=2"` → `{a:1, b:2}` |
| **7. Time filter** | Drop events outside `--after`/`--before` | `SystemTime` within the bounds |

Transforms run before splitting, so a transform that *replaces* a value changes what the split
parses. Split fields take no alias, and are added only where the event has no field of that name
in any case, so log content cannot overwrite a real field or `row_id`.

**Remembered transforms.** Command lines, images and users repeat, so each transform keeps its
results by value, up to a fixed amount of text, for as long as the working database is being filled.
Only a transform that cannot carry state from one call to the next qualifies. Its code is parsed, and
anything beyond functions, imports and constants at module level, or a `global`, a decorator or a
default that is not a constant, makes it run on every value.

**Schema.** Columns are added as fields appear. Events go in by batches of 250, in input order, so
row IDs follow the log. The first batch declares all its columns in one `CREATE TABLE`: adding them
one by one makes SQLite parse the whole declaration again each time, which costs a small file more
than inserting its rows.

**Types.** A column takes its type from the first value it receives: `INTEGER`, `NUMERIC` for floats
(so ranges compare numerically) or `TEXT`. Integers beyond SQLite's signed 64-bit range are stored
as floats and may be rounded; the run warns once and names the fields.

**Reserved names.** SQLite reads `rowid` and `oid` as the row ID unless a column declares them, so
every table declares both, as `TEXT`. A field of either name (`row_id` becomes `rowid` once cleaned)
is stored there, and a rule naming one reads that field. Detections leave the columns out unless an
event filled them; a database saved with `--dbfile` keeps them. A correlation plan that identifies
events by `rowid`, the backend's default, is refused: Zircolite converts rules with `row_id`.

**Spellings.** SQLite column names ignore case, so `ProcessId` and `ProcessID` share a column. An
event carrying both stores the first value that is not empty. Ingestion records how each event
spelled its fields and output prints that spelling, so every layout prints an event the same way.
The time field always prints under its `--timefield` name, which the Timesketch template and the
Viewer look up.

When a rule has several SQL statements, an event matched by more than one is kept once, before
`--limit` applies.

### Event filter bounds

The [early event filter](Advanced.md#early-event-filtering) maps each channel the ruleset names to
the EventIDs its rules can match. It reads them from each rule's **SQL**, not from its `eventid`
metadata, which collects negated values too:

```yaml
detection:
    selection:
        Channel: Security
    filter:
        EventID: 4624
    condition: selection and not filter
```

That rule's metadata says `eventid: [4624]`, the one ID it excludes.

A channel keeps every EventID when a rule on it:

- does not mention `EventID`, or has an `OR` branch that does not;
- constrains it under a `NOT`, or in a form the scan cannot read (`>`, `LIKE`).

A rule naming EventIDs but no channel switches the filter to two separate lists, of channels and of
EventIDs, each used only when every rule constrains it. A rule bounding neither therefore turns the
filter off. So does a statement holding a `BETWEEN`, a `JOIN`, a `WITH` or a set operation, which is
not read at all, a correlation plan, or an older correlation without a channel.

The filter judges the raw event, before flattening. An event whose configured fields disagree is
kept, since the flattener decides which value lands in the column.

## Rule execution

JSON rulesets are decoded once. pySigma is loaded only to convert native rules or apply a pipeline,
and for correlation plans and keyword rules, which run through its SQLite backend. All the Sigma YAML
files of a run are merged before conversion, so that filters and references across files resolve.

### Analysis cache

Each statement is normalised, scanned, planned and test-compiled once. The command line keeps the
results in your cache directory, so that later runs and worker processes do not repeat the work:

| System | Directory |
|--------|-----------|
| macOS | `~/Library/Caches/Zircolite` |
| Windows | `%LOCALAPPDATA%\Zircolite\Cache` |
| Linux | `$XDG_CACHE_HOME/zircolite`, or `~/.cache/zircolite` |

- Each selection of rules has a file, and the eight newest are kept. A new selection analyses only
  the statements those files lack.
- The key covers the statements, the Python version, the SQLite build and the analysing code, so an
  upgrade never reads outdated results.
- The Docker image and the binaries ship a read-only file holding every bundled statement.
- Without a cache file, the main process hands its analysis to the workers through the run's
  temporary directory. Library callers never write a cache.

[Command-line options](CLI.md#performance) covers the options and variables.

### Census pruning

Before the rules run, Zircolite reads the distinct `(Channel, EventID)` pairs present. A rule whose
bounds, the ones the event filter uses, miss all of them is skipped without being prepared.
Statements without bounds, correlations and aggregates always run.

### Correlation plans

A rule with a `correlation_plan` (SQLite backend 2) never runs its `rule` SQL. The backend's runtime
executes the plan instead: it builds each stage as an indexed temporary table, runs the result and
diagnostic queries, then fetches the evidence by `row_id`. Plans are never repaired, scanned or
prefiltered. One that this install cannot run is reported at load and recorded as a rule error.

### Literal prefilter

Most rules match with `LIKE` patterns. The prefilter reads the fields those patterns name once,
finds which events contain each pattern's necessary literal, and runs each query only over those
candidate events. SQLite still evaluates the whole condition on every candidate, so detections are
identical with the filter on or off.

![One search of the column finds every rule's LIKE literals; the rows holding a literal form a bitmap of candidates, SQLite runs the full WHERE on those rows only, and the detections equal a full scan's](pics/prefilter.svg)

- **When it runs.** `auto` builds it for databases of 1,000 events or more and rulesets with 32
  eligible queries or more. `literal` forces it, `off` disables it. It needs SQLite's JSON1.
- **What gives a literal.** Only plain `SELECT * FROM logs WHERE …` statements qualify. A `LIKE`
  gives its longest run of three characters or more, a `REGEXP` the longest run every match must
  contain, a text equality its value. `AND` intersects candidates, `OR` unions them, `NOT` gives no
  bound.
- **Regexes.** Syntax the reader does not model gives no bound. Under `(?i)`, runs break at `i`, `k`,
  `s` and non-ASCII characters, which the `regex` module also matches to other letters (U+0130,
  U+212A, U+017F, …).
- **Search.** Each field has one search for all its literals: the
  [compiled kernel's](#processing-modes), or pyahocorasick's automaton without it.
- **Sources.** For a fresh EVTX database, ingestion records which fields occur with each Channel and
  EventID, and the prefilter reads a field only where it can occur and some rule needs it. When that
  would save less than half the values, or the database changed since, it scans the whole field.
- **Running a rule.** A rule without candidates is not sent to SQLite at all, and in most files that
  is nearly every rule. Others get their candidates' row IDs ahead of their own condition. Candidates
  covering half the rows the rule's bounds select, or more, are not worth handing over.
- **Fewer columns.** On the same databases, a large result set selects only the columns that can hold
  a value for the sources it admits. Detections leave NULLs out anyway; CSV keeps every column.
- **Budget.** A field whose index would grow past a cap gives no bound, which costs time, never
  detections.
- **Between files.** A process keeps what it learned about the rules (compile checks, bounds and
  searches), never rows, since a worker meets the same rules in every file or slice.

## Processing modes

[Advanced → Automatic processing optimization](Advanced.md#automatic-processing-optimization)
describes the two layouts and how auto mode picks one. Only per-file runs are parallel: each worker
holds one database at a time. `--strict` and `--profile-rules` turn parallelism off, because a parse error
and a per-rule timing both need one file at a time.

**Executors.** Threads share one GIL, which every SQLite row step releases and takes back, so thread
workers queue behind each other. On 450 EVTX files averaging 16 MiB, twenty threads ran 2.4
times slower than one file at a time, and ten processes 3.9 times faster. Hence the
[process threshold](Advanced.md#parallel-processing) of `--executor auto`.

**Workers.** Worker processes start from one file holding the rules, the settings and the work list,
and return summaries and file paths rather than match lists. They print nothing, since they share one
terminal: the main process prints each warning once, with the number of databases that raised it.

**Working storage.** With `--working-db disk`, each worker owns a temporary SQLite file, removed at
the end. Either way the database is recreated between files, which gives its memory or disk space
back. A rule's matches stay in memory up to 512 rows or 1 MiB, then go to a temporary file.

**Kernel.** Flattening, the event filter, the keyword text and the prefilter's scan run in a compiled
kernel when it was built from the current `flatten_kernel.py`. Otherwise the same source runs as
Python, slower and with the same results; `--flatten-backend cython` stops the run instead. The
literal search is the exception: it would be slow as Python, so pyahocorasick takes over.

**Timers.** A nested stage timer pauses its parent, so no time counts twice, and worker times are
summed apart from wall time. Memory is sampled at phase boundaries, and ten times a second over the
whole process tree under `--performance-json` or with a process pool. `output` covers detections,
templates, the timeline and the package; `finalization` covers `--dbfile`, closing the working
databases and removing temporary files.

**Exports.** The shipped NDJSON, Splunk, ELK, Zinc, Timesketch and SARIF templates are recognised by
content and rendered without Jinja, with the escapes of its `tojson`. Each worker writes its rows as
its rules run, and the main process joins them. A modified or custom template goes through Jinja and
needs every match in memory. A failed export makes the run exit `1`, after the detections are
written.

An export to a new path is written beside it and renamed. An existing file, or an append, is written
in place, which keeps hard links, permissions and named pipes.

### Memory budget

Auto mode, the worker count, the parallel throttle and the package writer all read the host's
available RAM, bounded by the container's limit. On Linux with cgroup v2 mounted at `/sys/fs/cgroup`,
Zircolite checks the process's group and each visible ancestor: the limit, minus current use, plus
the page cache the kernel can reclaim. The lowest figure wins. Unlimited or unreadable groups, other
mounts and cgroup v1 fall back to the host's figure.

### Slices of large EVTX files

A parallel run is only as fast as its biggest file, and holds that file's whole database in one
worker. So Zircolite cuts a plain EVTX file into slices of about 65,536 records or 128 MiB, whichever
a slice reaches first, each a working database of its own. A file holding less than two slices is
read whole.

![Without slices, one 1.3-million-record file keeps one worker busy long after the others finish. With slices, its chunks spread over every worker, and each rule's matches merge back into one entry for the file](pics/evtx-slices.svg)

- **A slice** is a copy of the file header followed by some of the file's 64 KiB chunks, read in
  place. Slices follow the parser's order: from the lowest record number, wrapping around the end of
  the file where a circular log keeps its oldest events. The counts come from the chunk headers, so
  the same slice size cuts a file the same way on every machine.
- **Two bounds**, because records differ in weight. A dense log closes its slices on the record
  count. Forwarded events carrying their rendered text would make databases of 330 MiB that way, so
  their slices close on the size, at about 110 MiB each.
- **The size** is `--slice-size`. `auto` starts from 128 MiB and halves it, down to 16 MiB, in the
  two cases [Advanced](Advanced.md#automatic-processing-optimization) gives. Below that, a slice no
  longer repays the worker that loads the rules for it. `auto` reads the machine's total memory
  rather than what is free, so that two runs cut alike. `--no-auto-mode`, `--executor thread` and
  library callers cut at 128 MiB.
- **Why 128 MiB.** On eleven channels, memory peaked at 2.7 GiB with 128 MiB slices and 3.4 GiB with
  256 MiB. At 64 MiB it peaked at 2.4 GiB, for 6.5% more CPU time.
- **The cut is part of the result.** Column types and row IDs follow the slices, so a run that cuts a
  file says how, on the `Workers` line and in `--performance-json` (`settings.slice_size_mib`). Row
  IDs stay unique and increasing within a file, but not consecutive.
- **Planning** reads the header of every chunk of the files big enough to cut: 2.8 s for 15 GB in 108
  files, read cold from an SSD.
- **Output.** Detections list each rule once per file, with the matches in slice order, and the
  timeline names the source file. `--performance-json` lists each slice as `file [n/total]`, and a
  package stores each as a part.

A file is read whole wherever a database boundary would show:

- a ruleset with correlations, or with a statement that groups, orders, limits or holds a subquery;
- `--limit`, `--dbfile`, `--keepflat`, CSV output, and templates that need every match;
- unified and sequential runs, a single file under `--executor thread`, and compressed EVTX;
- an all-events timeline with `--after` or `--before`, whose event references would shift with each
  record the range drops;
- a file with an empty or damaged chunk before its last one.

A slice that yields more records than its chunk headers claim stops there, and is reported as read
in part.

## Package pipeline

`--package` copies every ingested event out of the working databases, links the detections to them,
and writes Parquet into a zip beside a prebuilt viewer. Using a package is covered on the
[Zircolite Viewer](Viewer.md) page. The work has two stages, so that only the main process ever loads
duckdb:

```mermaid
flowchart LR
    DB["Working database (one part)"] -->|"after ingestion, before the rules"| S1["Stage 1: spool"]
    R["Rule execution"] -->|"result sink"| S1
    S1 -->|"NDJSON, hits CSV"| S2["Stage 2: duckdb"]
    S2 -->|"Parquet, manifest"| Z["zircolite-package-RAND.zip"]
    V["gui/viewer/"] --> Z
```

### Stage 1: the spool

Each working database is copied to temporary files by the process that holds it.

- **Events** are copied right after ingestion, before the first rule adds columns and indexes the
  package must not carry. They go out as NDJSON, with each column's types and the time range, so the
  next stage never scans for them.
- **Disk space.** On Python 3.14 or later the files are compressed with zstd, which shrinks events
  about thirty-fold at almost no cost. Earlier versions write them plain while the disk keeps a 6 GiB
  reserve, and as gzip below that.
- **Speed.** A row fills a few dozen of hundreds of columns, so each batch reads the columns the one
  before it filled, and reads again in full any row holding others. In a run that is not already
  parallel, `--working-db disk` lets up to eight processes copy a database of 200,000 rows or more,
  within `--parallel-workers`; `--no-parallel` keeps one.
- **Hits.** Each match is recorded by its row ID. An alert's evidence events count as hits of the
  correlation.
- **Refusals.** A field starting with the reserved `_zl_` prefix, a `row_id` outside `0`…`2³² − 1`,
  or an alert citing a table other than `logs` fails the package.

A failing package never stops the rules: the run still writes its detections, then reports the
error, writes no package and exits `1`.

### Stage 2: Parquet

`PackageBuilder` first checks that the spool holds every ingested event. JSON and Parquet support
must be built into the installed duckdb, which is never allowed to download an extension.

DuckDB gets up to four threads and half the [available memory](#memory-budget), at most 32 GB,
because spilling to disk can dominate: 1.9 million events of 386 columns took 31 s with 3 GB and 13 s
with 12 GB. Under 4 GiB available, it gets one thread. The limit bounds DuckDB's buffers, not the
whole process.

- **Types.** Integers only → `BIGINT`, reals only → `DOUBLE`, anything else `VARCHAR`, so no integer
  above 2⁵³ goes through a double.
- **Names.** A column takes the spelling of the first part that has it, except the time field. Other
  spellings go into the manifest and `_zl_spelling`.
- **Identity.** Every event is `_zl_uid = part × 2³² + row_id`, below 2⁵³ for fewer than 2²¹ parts,
  so JavaScript holds it exactly.
- **Limits.** See [package size limits](Viewer.md#size-limits).

| File | Contents |
|------|----------|
| `events.parquet` | `_zl_uid`, `_zl_part`, `_zl_time` (`TIMESTAMP`, UTC), `_zl_spelling`, then every column |
| `rules.parquet` | One row per matched ruleset entry: `key`, title, level and `level_rank`, tags, tactics, techniques, counts |
| `hits.parquet` | Distinct `(rule_idx, _zl_uid)` pairs, sorted |
| `alerts.parquet` | One row per correlation alert |
| `alert_events.parquet` | `(alert_idx, _zl_uid, ord)`: each alert's evidence, in order |
| `text.parquet` | `(_zl_uid, _zl_text)`: each event's values, lowercased and joined by `chr(31)`, for full-text search |
| `explore.parquet` | Optional: `_zl_uid` in time order, with `_zl_time` and any host, channel and EventID |

`data/manifest.js` carries the format and Zircolite versions, the creation time, the run settings
(never the command line), the totals, every column with its type, the parts, the failed inputs, the
warnings, and every file with its size, SHA-256 and chunks.

### Wrapping for `file://`

A page opened from `file://` may run the scripts beside it but not fetch files. Every binary
therefore becomes scripts: each 3 MiB chunk is one call, `__zircolite.chunk("<name>", <seq>,
"<base64>")`, and the manifest is `__zircolite.manifest({…})`.

```text
index.html  app.js  app.css  README.txt  THIRD_PARTY_NOTICES.txt
assets/duckdb-eh.wasm.gz.NNNN.js  assets/duckdb-browser-eh.worker.js.gz.NNNN.js
assets/parquet.duckdb_extension.wasm.gz.NNNN.js
data/manifest.js  data/{events,rules,hits,alerts,alert_events,text}.parquet.NNNN.js
data/explore.parquet.NNNN.js          only with --package-explore-index
```

`gui/viewer/viewer.json` lists the viewer files to copy and to wrap, and the `data_format` the
viewer reads, which must equal `PACKAGE_FORMAT` in `package.py`. The zip is written inside the
destination directory and moved into place once complete.

The command line keeps a ready-made zip of the viewer's own files in `package-assets/`, under the
[cache directory](#analysis-cache), and checks it against the current files before each use. It never
holds events or a manifest.

### The viewer

`gui/source/` holds the sources (Svelte 5, TypeScript, Vite). `gui/viewer/` is the committed build,
and the only part of `gui/` that ships.

- **Boot.** The manifest loads first, so the summary shows before the data. Each data file is checked
  against the manifest's chunk count and size, and the event and hit counts must match its totals.
  DuckDB-WASM and its Parquet extension come from the package, without network access.
- **Queries.** One query runs at a time and can be cancelled. Requests go in *lanes*, one per part of
  a view, where a newer request replaces the older one. SQL is built only from checked identifiers and escaped
  literals.
- **Search.** The matches of a word are computed once, into a temporary table the list, the strip and
  the counts share. So are those of a field search starting with a wildcard, when its column holds
  64 MiB or more: on 1.87 million events, `Message:*error*` went from 45 s to 12 s. A smaller column
  is searched in place, since a table costs more than it saves.
- **Progress** counts queries and the slices of a search, not DuckDB-WASM's own query progress: that
  needs `new Function`, which the page's content security policy forbids.
- **Sorting.** Text sorts by its first 128 characters, ignoring case: sorting whole values of a long
  column such as `Message` ran DuckDB-WASM out of memory.
- **The console.** User SQL reaches DuckDB only as a string passed to its `query()` table function,
  which accepts exactly one `SELECT`, so a second statement is a parse error.
- **Text, never markup.** `tests/test_viewer_source.py` fails on `{@html}`, `innerHTML`, `eval` and
  similar sinks in `gui/source/src`, and on a page without its content security policy.

## Timeline pipeline

[`--timeline`](Usage.md#timeline) renders and sorts its rows in the process that holds each working
database. The main process merges the sorted files into the final CSV or JSONL.

- **All events** (the default scope). Each database's records are read in order beside its matches,
  to give one row per record. Files of the same name in different directories keep distinct source
  references, and equal timestamps sort by row type, source and position. Every collected record is
  kept, copies included.
- **Detections only** (`--timeline-scope detections`). Each match becomes a line that starts with its
  sort key: the time, with unreadable ones last, the rule's place in the ruleset, then the event's
  identity.
- **Duplicates**, in the detections scope only. An event is identified by its computer, channel and
  record ID, and copies of it give one line. An event lacking one of them is identified by its
  fields, and keeps as many lines as the file holding the most of them.
- **Order.** Lines are sorted as bytes, 16 MiB at a time, and merged without being parsed. Neither the
  layout nor the number of workers can change the order.
- **Fields** in `Details` and `ExtraFields` are listed by name, since a unified database and a
  per-file one hold an event's columns in different orders. `row_id` never appears, for the same
  reason.
- **Writing.** The file is written beside the destination and moved over it once complete. A failure
  makes the run exit `1`, after the detections are written.

## Module map

All the logic lives in the `zircolite/` package. `zircolite.py` is a shim that calls
`zircolite/cli.py`; `python -m zircolite` goes through `__main__.py`.

| Module | Contents |
|--------|----------|
| **Command line** | |
| `cli.py` | The whole command line: `parse_arguments`, `discover_files`, `main` |
| `__main__.py` | Entry point for `python -m zircolite` |
| `__init__.py` | The public re-exports, deliberately without `cli`, which would make `from zircolite import console` resolve to the submodule |
| `run_config.py` | `SETTINGS`: one row per option, with YAML key, default and merge rule |
| `config_loader.py` | Loads and validates YAML run configurations; generates the template |
| `config.py` | Dataclasses passed to the engine (`ProcessingConfig`, `ExtractorConfig`, …) |
| `assets.py` | Finds the shipped `config/`, `rules/`, `templates/` and `gui/viewer/` |
| `console.py` | Rich output: theme, detection tables, ATT&CK panels, hyperlinks, reports |
| `progress.py` | The main process's progress line and the parallel workers' board |
| `shutdown.py` | `Ctrl+C`: finishes the current batch and writes results; `SharedFlag` stops the workers |
| **Input** | |
| `formats.py` | Input format registry: flag, YAML value, extension, encoding, reader |
| `detector.py` | `LogTypeDetector`: format, log source and timestamp field |
| `extractor.py` | `EvtxExtractor`: log line or XML element → event dict |
| `_json.py` | JSON reading and writing with msgspec |
| `jsonstream.py` | Validating JSON-array reader with an optional C parser |
| `streaming.py` | `StreamingEventProcessor`: single-pass read, flatten, transform, insert |
| `flatten_kernel.py` | The compiled kernel's source, with the types in `flatten_kernel.pxd`; built as `_flatten_native` |
| `event_filter.py` | `EventFilter`: the early filter's per-channel bounds |
| `spellings.py` | Field spellings a column does not carry, recorded and restored on output |
| `evtx_slices.py` | [Slices](#slices-of-large-evtx-files) of large EVTX files: the plan and the reader |
| **Rules** | |
| `rules.py` | `RulesetHandler` (Sigma → Zircolite), `RulesUpdater` |
| `rule_selection.py` | Which loaded rules run (`-R`, `--min-level`, `--rule-status`, tags) |
| `sqlscan.py` | Quote-aware rule-SQL reader, and the OR-chain depth repair |
| `analysis_cache.py` | Rule SQL analysis [kept between runs](#analysis-cache) |
| `core.py` | `ZircoliteCore`: database management, indexes, rule execution, output |
| `prefilter.py` | The [literal prefilter](#literal-prefilter) |
| `correlations.py` | Correlation plan checks, alert rows and diagnostics wording |
| `fulltext.py` | The keyword-search column and the record of how it was made |
| `attack.py` | MITRE ATT&CK technique and tactic IDs from Sigma tags |
| **Runs** | |
| `processing.py` | Coordinates per-file, unified and parallel runs; aggregates results |
| `parallel.py` | `MemoryAwareParallelProcessor`: worker scaling and memory throttling |
| `performance.py` | Stage timers, per-file metrics and the `--performance-json` report |
| `utils.py` | Logging, `MemoryTracker`, compressed input, mode heuristics, the [memory budget](#memory-budget) |
| **Output** | |
| `results.py` | Temporary storage of matches, incremental JSON output, the merge of sliced results |
| `templates.py` | `TemplateEngine` (Jinja2 output) |
| `exports.py` | Shipped row and SARIF exports, rendered without Jinja |
| `timeline.py`, `timeline_events.py` | The [timeline](#timeline-pipeline), detections only and all events |
| `package_spool.py`, `package.py` | The [package's](#package-pipeline) two stages |
| `package_cache.py` | Compressed viewer files reused between packages |

### Dependencies

| Package | Purpose |
|---------|---------|
| `msgspec` | Fast JSON parsing |
| `ijson` | Incremental JSON-array parsing |
| `pyahocorasick`, `pyroaring` | Literal prefilter: its search without the compiled kernel, and its row sets |
| `regex` | Rule `REGEXP` matching with a per-value time limit |
| `rich`, `rich-argparse` | Terminal output and coloured help |
| `RestrictedPython` | Sandbox for field transforms |
| `pySigma` and backends | Native Sigma rule conversion; the SQLite backend's runtime runs correlation plans and keyword rules |
| `evtx` (pyevtx-rs) | EVTX parsing |
| `jinja2` | Output templates |
| `lxml` | XML input |
| `chardet` | Encoding detection |
| `psutil` | Memory tracking and parallel-processing heuristics |
| `requests`, `urllib3` | Ruleset updates (`-U`) |
| `tzdata` | Time zone names on Windows (`--timezone`) |
| `pyyaml` | YAML configuration |
| `py7zr` | 7-Zip archives, imported only when a `.7z` is opened |
| `duckdb` | Writing `--package` Parquet tables |

Installing also needs setuptools and Cython, to compile the kernel. `evtx` publishes wheels
for Linux (x86_64, ARM64), macOS and Windows x64; it is imported lazily when reading EVTX
files and is only required for EVTX input.

## Bundled asset resolution

`assets.py` finds the files shipped under `config/`, `rules/`, `templates/` and `gui/viewer/`,
whatever the working directory.

For every value a user can set (`--config`, `--ruleset`, `--template`, the templates behind
`--timesketch` and `--navigator-output`, and the `rules` and `templates` of a `-Y` file), a file of
that name in the working directory wins, and anything else falls through to the shipped copy. Only a
path that starts with the shipped directory falls back, so `-r myrules/windows.json` still reports
itself missing.

The command line warns when a working-directory copy replaces a default you did not
name. `--package` never takes the viewer from the working directory.

The shipped copy is the first of these that holds the file:

| Order | Root | Applies to |
|-------|------|-----------|
| 1 | the directory holding the executable | binaries only |
| 2 | the `_internal/` beside the executable | binaries only |
| 3 | the repository root | source checkouts |

The executable's directory comes first, so that editing the copies a release ships beside the binary
takes effect without a rebuild. `-U` installs rules there too, never into `_internal/`, or into
`./rules` when that directory is read-only.

## Packaging

The standalone binaries are PyInstaller *onedir* builds from `Zircolite.spec`.
`tools/package-release.py` adds the editable `config/`, `rules/`, `templates/` and `gui/viewer/`
beside the executable, with the documentation and the licences, and zips it all with Unix modes and
symlinks, which `unzip` restores. Building, testing and the CI gates are in
[CONTRIBUTING.md](https://github.com/wagga40/Zircolite/blob/master/CONTRIBUTING.md#building-the-standalone-binary).

### Why onedir

A onefile executable unpacks its runtime into a temporary directory on every start: 2–4 s per run on
macOS, against about 0.37 s for onedir or source. It also needs a temporary directory that allows
execution. The `_internal/` directory stays because flattening it would put the `zircolite/` package
beside the `Zircolite` executable, and the two names collide on case-insensitive filesystems.

### Why PyInstaller

It gives a portable directory in 17 to 30 s, without patches, that starts and runs as fast as a
source checkout. Two alternatives were tried on macOS arm64. Nuitka's standalone build started
faster but ran 5 to 18% slower and needed local loader patches. PyApp ran faster, but installs
itself per user on the first run.

### Support floors

[Usage → Standalone binaries](Usage.md#standalone-binaries) lists the floors themselves.

| Target | What sets the floor |
|--------|---------------------|
| `linux-x64`, `linux-arm64` | The build runs in a `manylinux_2_28` container on a python-build-standalone interpreter; a runner's own Python would carry the runner's glibc |
| `macos-arm64` | The `macos-15` runner with `MACOSX_DEPLOYMENT_TARGET=15.0`; the wheels it selects target macOS 15 |
| `windows-x64`, `windows-arm64` | Python 3.14 supports nothing older than Windows 10 |

### Windows ARM64

`pdm.lock` cannot install on Windows ARM64: `evtx` publishes no `win_arm64` wheel, and `jq`, which
pySigma requires, does not build there. `tools/install-win-arm64.py` installs the locked requirements
without those two into a uv environment, adds an `evtx` wheel built from pyevtx-rs with maturin,
installs Zircolite editable so that the kernel compiles, and points PDM at that environment. pySigma
imports `jq` only for a transformation Zircolite never uses.

## SQLite behaviour

### Pragmas

Every database gets `page_size` `65536` and `threads` `min(8, cpu_count)`. Windows events are wide,
and with SQLite's default 4 KiB pages many spill into overflow chains. The largest page size cuts
memory on large inputs, for about a millisecond per file on tiny ones. The rest depend on where the
database lives:

| Pragma | In memory | On disk (`--working-db disk`) |
|--------|-----------|---------|
| `temp_store` | `MEMORY` | `FILE` |
| `mmap_size` | `268435456` (256 MB) | `0` |
| `journal_mode` | `MEMORY` | `WAL` |
| `synchronous` | `OFF` | `NORMAL` |
| `cache_size` | `-128000` (128 MB) | `--sqlite-cache-mib` × `-1024` (default `-65536`) |
| `locking_mode` | `EXCLUSIVE` | — |
| `wal_autocheckpoint` | — | `10000` |

A library caller that passes a file path in `db_location` and keeps `working_db="memory"` gets the
in-memory `temp_store` and `mmap_size` with the on-disk values of the others.

### The `regexp` function

SQLite ships no `REGEXP`, so Zircolite registers one.

- **Patterns are validated first** with Python's `re`. An unsupported construct such as `\p{L}`
  marks the rule as broken.
- **Values are compared as text**, as `LIKE` does with numbers.
- **Repeats at either end are not searched.** The function only answers whether a value matches, so
  `\w+foo.*` is searched as `\wfoo`: the same answer, without trying every length. Warnings always
  quote the rule's own pattern.
- **Each match has a one-second budget.** The logs choose the input of every rule regex, and a
  backtracking pattern such as `-f(?:.*\)){1,}.*"` (Invoke-Obfuscation VAR+) could run for hours on a
  crafted command line. A value over budget is a non-match for that event, with a warning naming the
  rule, and the summary counts these events.
- **Short values need no clock.** Reading the CPU time costs more than searching most of them, so
  each pattern has a length under which even its worst case takes a few milliseconds. Only longer
  values are timed. Patterns that repeat a choice without a limit, as the one above does, always are.

### Typing and collation

Columns are `INTEGER`, `NUMERIC` or `TEXT` with `COLLATE NOCASE`, which changes text comparison but
not numeric equality or ranges. A ruleset converted with the backend's `collate_nocase` option
therefore gives the same results as one without it.

In a unified run, a column's type comes from the first value seen across all the files. Per-file and
parallel runs rebuild the table for each database, so the same field can have another type in another
file.

### Indexes

Every database gets `idx_eventid` and `idx_channel_eventid`, or `idx_channel` when the data has a
Channel but no EventID ([Usage → Database indexes](Usage.md#database-indexes)). With an index on
Channel alone, SQLite fetches every row of the channel to check its EventID, which took 1.6 times as
long on six channels. `idx_eventid` serves the rules that name only an EventID.

`ANALYZE` follows, once the ruleset is loaded and any automatic index built. Rules can more than
double the number of columns, and without statistics SQLite prices rows by column count and stops
using selective indexes.

### Keyword search text

Keyword rules from pySigma's SQLite backend search a `_sigma_fulltext` column: every value of the
source event, one per line, taken before flattening. It is built only when a loaded rule or
correlation plan needs it. Every value is then held twice, so ingestion slows and the database grows.

The text cannot be rebuilt from the flattened columns, so Zircolite never invents it. The
`_zircolite_fulltext` table records how the text was made and travels with a saved database. A
keyword rule runs only when that record matches and every row holds text; otherwise it is reported
as an error. Detections, CSV headers, `--keepflat` and packages leave the column out.

## Automatic SQL repairs

When SQLite cannot prepare a rule, Zircolite tries each repair below once. They run only on that
error, so they never touch a statement that compiles. A rule that still fails is reported at the end
of the run (`--debug` shows the SQL error).

**Missing columns.** SQLite resolves column names at preparation, so a rule naming one field the data
never produced fails as a whole. The absent columns are added as `NULL`, which evaluates the rule
exactly as against events lacking those fields; `|exists: false` becomes `IS NULL`. The
`required_fields` of a backend-2 ruleset are added too.

**Over-deep expressions.** Some rules list thousands of values, such as vulnerable driver hashes. The
backend emits them as one `a OR b OR c …` chain, whose depth passes SQLite's limit of 1,000. Long
chains are rebalanced into a tree of depth O(log n), and two properties keep this safe:

- **Only `OR` is regrouped, never `AND`.** The `AND` in `x BETWEEN a AND b` is syntax: regrouping it
  compiles cleanly and returns the wrong rows. `OR` has the lowest precedence, so splitting on it
  always preserves meaning.
- **Anything the scan does not model leaves the statement untouched**, such as comments, set
  operations or a parenthesised `SELECT`.

An over-deep statement may need both repairs, in that order. The `sigma` field in
`detected_events.json` always reports the declared SQL, and `--save-ruleset` writes it as pySigma
produced it. A repaired query can return the same events in another order.

### Reading a statement

`sqlscan.scan_query` lexes each statement once and answers every question asked about it: its
channels, EventIDs, columns and `REGEXP` patterns, whether an empty input leaves it empty (census
pruning), and whether it judges each row on its own (EVTX slices).

It is a lexer rather than a regex because names and values look alike. The backend quotes every name
that is not a plain identifier, such as `event.code`. A name inside a string is not a column:
`CommandLine LIKE '%user=bob%'` must not add `user`. Nor is one bound with `AS`: a NULL `event_count`
column would shadow a correlation's `HAVING event_count >= 3`.

### Negated conditions on absent fields

Sigma reads a condition on a missing field as false, so `selection and not filter` matches when the
filter names a field the event lacks. SQLite evaluates that comparison to `NULL`, and `NOT NULL` is
`NULL`, so the row would be dropped: a Sysmon network event without `CommandLine` would escape a
negated command-line filter.

Unlike the repairs, this rewrite applies to every statement. It wraps the operand of each prefix `NOT`
in `COALESCE((…), 0)`, turning that `NULL` back into the false Sigma means. `NOT LIKE`, `NOT IN` and
`IS NOT NULL` compare rather than negate and are left alone, as is a `NOT` over a `BETWEEN` or `CASE`.
