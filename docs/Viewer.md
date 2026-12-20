# Zircolite Viewer

`--package` writes one zip holding **every event** of a run, not only the matched ones,
together with the detections, the correlation alerts and a summary of the run. Extract it
and open `index.html`: the Zircolite Viewer runs in the browser, offline, with nothing to
install and no network request (its content security policy forbids them). Whoever receives
the zip can search the events and move between detections, hosts, accounts and processes.

The viewer is tested in current Chromium and Firefox. On large packages, Chromium browsers
and Safari answer faster than Firefox.

![The Overview of a package](pics/viewer-overview.webp)

## Making a package

```shell
python3 zircolite.py --events logs/ --package
python3 zircolite.py --events logs/ --package --package-dir /cases/host1
```

`--package` (`-G`) writes `zircolite-package-<RAND>.zip` to the working directory, or to
`--package-dir`, which must exist. In a [run configuration](Usage.md#yaml-configuration)
the keys are `output.package` and `output.package_dir`.

`--package-explore-index` (it implies `--package`; YAML `output.package_explore_index`)
adds a chronological index of event ids, times, hosts, channels and EventIDs. Explore uses it
in time order, with no column sort, when every search term is one the index covers (including
detection/time shortcuts such as `rule:`, `level:`, `tactic:`, `technique:`, `host:`, and
bare-word searches when the full-text index is present); the histogram strip, Timeline,
ATT&CK heatmap and Logons session bounds also read it, for a slightly larger zip
([figures](Benchmark.md#packages-and-the-viewer)).

- **Every event is kept.** The [event filter](Advanced.md#early-event-filtering) is off for
  the run. The time and file filters still apply: use them to make a smaller package.
- **It is written even when no rule matched**, beside the usual detections output.
- **Problems surface before the run.** The destination, the viewer files and duckdb's
  built-in JSON and Parquet support are checked before log ingestion starts, and a failed
  check stops the run there. duckdb is never allowed to download anything, and extensions
  other DuckDB programs installed in `~/.duckdb/extensions` are neither needed nor used.
- **A package is whole or absent.** It is assembled in a `tmp-zircolite-package-*`
  directory inside the destination, which needs room for the event spool, the Parquet files
  and the zip ([spool details](Internals.md#stage-1-the-spool); spools and Parquet files are
  deleted as each stage finishes), and moved into place when complete. If building it fails,
  Zircolite exits `1` once the detections are written.
- **The command line is not recorded**, so an archive password cannot leak into it. The
  package keeps the settings that shape what it shows: processing mode, time field, time
  bounds, `--limit`, number of rules.

Repeated exports reuse a verified cache of the viewer's own files, never of event data
([cache variables](Usage.md#performance)).

### Size limits

The browser holds the data in WebAssembly memory, which stops at 4 GB.

| Over 1 GiB as Parquet | Result |
|-----------------------|--------|
| The events | The package is refused. Narrow the run with `--after`/`--before` or `-s` |
| The full-text index | Left out, with a warning: bare-word searches scan every field, more slowly |
| The Explore index | Left out, with a warning |

### Who should see a package

> [!WARNING]
> A package holds everything the logs recorded: account and host names, command lines, IP
> addresses, file paths. Share and store it as you would the logs themselves. The
> `README.txt` inside says the same.

## Opening a package

1. Extract the whole zip.
2. Open `index.html` from the extracted folder; double-clicking usually works.

The page cannot run from inside the zip, because it loads the files beside it. While it
loads, it lists its steps, with how much of the data has arrived and how long a slow step has
taken. It checks that every file arrived whole and that the engine holds exactly the events
and matches the package lists. A truncated package is reported, never shown incomplete.
These checks compare counts and sizes, not checksums.

All times are UTC; `--timezone` applies to the [`--timeline` file](Usage.md#timeline), not
to the Viewer.

**Filters.** The search box (with field, shortcut and value autocomplete and an **Apply**
button while edits are pending), the time range and **Detections only** (events at least one
rule matched) apply to every view, unless a view says otherwise. Each field filter,
single-field `OR` group, time range and **Detections only** toggle shows as a chip with an ×,
alongside **Clear all** when two or more filters are active (bare-word and multi-field `OR`
terms stay in the search box). **History** recalls up to 10 recent searches. The filters, the
view, the table columns and the open event live in the page's address, so **Back** steps
through an investigation and a bookmark reopens it.

**Top bar.** **Syntax** (and the **`?`** button) opens the search help, **Run details** the
run summary and its warnings (a `--limit`, narrowed time bounds, inputs read in part, a
missing full-text index…), and the theme switch offers Auto, Light and Dark.

**While the page works.** A slow query shows a bar under the top bar, and the foot of the view
says what is running and for how long. The bar fills when progress is known (the full-text
index, a search of every field or of a large field) and sweeps otherwise. **Stop** cancels
every query; **Run again** restarts them.

**Keys.** `/` focuses the search, `?` opens the help, `Esc` closes what is on top, `j` and
`k` move through events in Explore, and `Enter` opens one.

**The event drawer.** Clicking an event anywhere opens it in a drawer: the rules that
matched it (each with **Filter by this rule** and clickable ATT&CK technique pills), then its
fields grouped as System, User, Process, Network, File and registry, and Other (values over
12 lines or 1,200 characters start collapsed, with **Show full value**). Drag the drawer's
edge (or use the arrow keys on it) to resize it, use **↑ Prev** / **↓ Next** (when viewing
from Explore) to step through events, and filter fields by name or value with **Filter
fields…**. Each value has + (filter for it), − (filter it out), **Add col** / **Hide col**
and **Copy**. **Show JSON** and **Copy JSON** give the whole event, and **Events on _host_
within 5 minutes** shows what happened around it.

A value holding encoded text gets a **Decode** button. It decodes PowerShell encoded commands
(`-enc` and the other `-EncodedCommand` prefixes, only when they decode to UTF-16 text),
Base64 including gzip- or deflate-packed payloads, URL escapes and hex, three levels deep.
Results show as plain text, only when they read as text, first 64 KiB. A payload that breaks
off shows what it unpacked, marked **cut short**.

> [!NOTE]
> Logs come from the attacker's host, so decoding is bounded per value: 16 decodings, 4 MiB
> unpacked in total (1 MiB per compressed payload), the first 512 KiB searched. A decoding
> that hits a limit says which.

**Show in all events** clears the search, the time range and **Detections only**, returns to
time order, and scrolls the events table to the event, centred. It shows what happened just
before and after the event, whatever filter found it; Back restores the filters.

## The views

### Overview

Tiles for each severity level (and an **Unknown level** tile when some events were matched
only by rules with no Sigma level), a histogram of events and detections over time, the
ATT&CK tactics shaded by detection count, the top rules, hosts and users, and the run's
warnings. Every non-zero tile, tactic cell and entry opens Explore filtered to it. Drag
across the histogram, or use the arrow keys with Shift and `Enter`, to set the time range;
`Esc` clears it.

### Detections

![The Detections view, dark theme](pics/viewer-detections.webp)

The rules that matched, grouped by level from critical down, with the events each matched
under the current filters. Entries of one rule (one Sigma id, or one title when there is
none) form one row at their highest level. Sort **By severity**, **By matches** or **By
title**, expand or collapse every row (**Expand all** / **Collapse all**), filter locally by
title, ID, tactic or technique, by severity pill, or with **Correlations only** (shown when
the package has alerts), reveal hidden zero-match rules with **Show _N_ rules without events
here**, and export the shown rules with **Export CSV**. A row opens to show the description,
false positives, clickable technique pills, tags and ruleset entries; **Show events** opens
them in Explore, **Add to search** adds the rule, **Exclude rule** adds `-rulekey:…`,
**Show in Timeline** jumps to the timeline, and **Copy ID** copies the rule ID (or key when
there is none).

A correlation rule also lists its alerts for the whole package (the first 200), each with
its group keys, metric, time window, **Open window in Explore**, **Open evidence in Explore**,
and up to 500 evidence events.

### Explore

Every event that matches the filters, in a table sorted by time beneath the interactive
event/detection histogram strip (drag to zoom, **Reset zoom** to clear). The **Fields** panel
(collapsible on desktop, with **Collapse all** when fields are open) lists every field with
its coverage; open one for its ten most frequent values, each with + and −, or toggle it as
a column directly with `+` / `✓`. **UTC range…** in the time header (or the active range)
accepts a typed UTC range such as `2026-03-14 14:00..2026-03-14 14:30` or
`>=start <end`. Right-clicking a field cell offers **Copy value**, **Filter for** /
**Filter out** (or **Filter missing** / **Filter present** on empty cells) and **Hide column**
(Time and Level cells offer **Copy value**). **Export CSV** writes `Time (UTC)`, `Level` and
the shown columns, in the order shown, for up to 500,000 events (400 MB), defusing
spreadsheet formulas; **Export JSON** writes every field for up to 100,000 events (400 MB),
one object per line. Running exports can be cancelled with **Cancel export**.

![Explore with a column filter on CommandLine and the Image column's menu open on its rarest values](pics/viewer-explore-filters.webp)

**Column filters.** Under each column name is a filter cell; type, then press `Enter` (or
leave the cell):

| In a cell | Keeps events whose value |
|-----------|--------------------------|
| `powershell`, `net user` | contains the text, in any case |
| `4624` | is exactly the number, in every column |
| `=cmd.exe` | is exactly the text, in any case |
| `C:\Windows\*`, `*\cmd.exe`, `a*b` | matches the wildcards |
| `"a*b"` | contains the text as written, `*` included |
| `>4600`, `>=1 <10` | compares as a number (numeric columns) |
| `*` / `!*` | has a value / has none |
| `!x`, `!=x`, `!>5` | does not match; events without the field stay in |

A whole number is an exact match even in a column the package stores as text, as it stores
`EventID` when its sources mixed numbers and text; `*4624*` finds the digits anywhere. `!` leaves
matches out because `-` starts values analysts look for, such as `-enc`. `Esc` puts back what the cell held; an empty cell
removes the column's filter.

The funnel beside a column name opens its menu, which has:

- the sort, both ways;
- a form with the operators for the column's type: `contains`, `equals`, `starts with`,
  `ends with`, `matches the pattern`, `has a value` or `has no value` for text; `=`, `>`,
  `≥`, `<`, `≤`, `between`, `has a value` or `has no value` for numbers;
- **Not**, **Apply** and **Clear**;
- the column's values (**Find values** filters up to 100 shown values). They are counted
  under every filter except the column's own, so several can be ticked, then kept with **Show
  only these** or dropped with **Leave these out**. **Rarest first** lists the least frequent
  values first, where unusual activity tends to be;
- column controls: **Move left**, **Move right**, **Hide column**, and **Reset width** when
  resized.

The Level column's cell picks a level and up.

Every column filter is ordinary search text (`CommandLine:*"net user"*`,
`(Channel:Security OR Channel:System)`), so it shows in the search box and as a chip. It is
kept in the link, Back undoes it, and every view applies it. A column whose terms no single
filter describes, such as two contains, shows them read-only; edit them in the search bar, or
clear them from the cell.

**Sorting and columns.** Click a column's name to sort, again to reverse, and **Time (UTC)**
to return to time order; ties stay in time order, and text sorts by its first 128 characters,
ignoring case. Drag a name to move the column (or **Move left**/**Move right**), drag a header
edge to resize it (arrow keys on a focused edge, `Delete`, `Backspace` or a double click to
reset). The order, widths and sort are kept in the link.

When the results hold one kind of event, such as Security 4624 or Sysmon 1, **Columns for…**
shows the fields that tell those events apart, the host first. The search's own EventID and
Channel name the kind; otherwise the viewer looks when the results hold up to 200,000 events.
**Default columns** goes back.

### Timeline

![The Timeline: one lane per ATT&CK tactic, each mark coloured by its highest detection level](pics/viewer-timeline.webp)

Detections over time, one lane per ATT&CK tactic in attack order, plus one for rules
without a tactic. Each mark is coloured by its highest level. Hovering shows a crosshair and
tooltip. Use **Pan** or **Zoom** mode (or `Shift`-drag to brush-zoom), double-click,
**Zoom in** / **Zoom out** / **Show everything**, `Ctrl`/`⌘` + wheel to zoom, and the arrow
keys, `+`, `-`, `0`, `[` / `]`, `Enter` and `Esc` to move, zoom, step and open marks. **List
the marks** shows up to 500 marks as a text list grouped by lane. **Hide empty lanes** hides
tactics without marks; clicking a named tactic lane or a severity level in the legend
(`informational`–`critical`) filters the search. The visible window becomes the page's time
range (**Open window in Explore** lists its events). Clicking a mark opens its earliest
event; for multi-event marks in a named tactic lane, **Show these _N_ in Explore** lists them
all.

### ATT&CK

![The ATT&CK view](pics/viewer-attack.webp)

The ATT&CK matrix, shaded by events with detections: **Detected techniques** or the **Full
matrix**. Filter by T-ID or name, toggle sub-techniques beneath their technique (or all at
once in **Full matrix** mode with **Expand all sub-techniques** / **Collapse all**), and
export the detected layer with **Export Navigator JSON**. Tags the bundled catalogue does not list as active are shown
apart, never dropped: **revoked** (with the replacement), **retired**, or **unknown**. A
weekday-by-hour heatmap shows when detections happen.

### Entities

Hosts, users, IP addresses, processes, hashes and domains among the filtered events, with
their event counts, detection counts and first and last times. Values are grouped ignoring
case, and an empty value names nothing, so it is left out. Up to 500 rows show, busiest
first. Each column sorts on a click and has a filter cell with the
[column filter](#explore) syntax, such as `>=10` under Events or `admin` under Users.
Times are typed in UTC: `>=2021-06-03` or `<2021-06-03 08:00`. These filters narrow the table
only, never the search, and the count above the table counts what they keep. Column headers
stay sticky while scrolling; each table offers **Clear filters**, **Export CSV**, **Show
more** and row hover/focus **Copy** and `−` actions.

| Kind | Fields |
|------|--------|
| Hosts | `Computer`, `ComputerName`, `Hostname`, `host` |
| Users | `TargetUserName`, `SubjectUserName`, `User`, `UserName`, `AccountName` |
| IP addresses | `SourceIp`, `DestinationIp`, `IpAddress`, `SourceAddress`, `DestAddress`, `ClientAddress` |
| Processes | `Image`, `NewProcessName`, `ParentImage`, `ProcessName` |
| Hashes | `SHA256`, `SHA1`, `MD5`, `IMPHASH` |
| Domains | `QueryName`, `DestinationHostname` |

### Stacking

![Stacking Image and User, rarest first](pics/viewer-stacking.webp)

Least-frequency analysis: each value of one to three fields among the filtered events, rarest
first, with its events, hosts, events with detections, and first and last times. What few
events on few hosts carry is where unusual activity tends to be. Presets are offered when the
package has their fields: `Image`, `CommandLine`, `ParentImage + Image`, `Image + User`,
`ServiceName + ImagePath`, `TaskName`, `QueryName`, `DestinationIp + DestinationPort` and
`TargetFilename`, with Security 4688's `NewProcessName`, `ParentProcessName`,
`TargetUserName` or `SubjectUserName` standing in for Sysmon's names. **Add a field** stacks any other, and **Rarest first** / **Most common first** flips the
order. Values are grouped ignoring case. Events
without a stacked field are left out unless **Include missing values** is on, which lists them
as `(missing)`. Each column sorts and filters like [Entities](#entities). A row opens exactly its
events in Explore. Up to 1,000 rows show.

### Logons

![The Logons view: lateral movement drawn from source addresses to the hosts they reached, above the table of links](pics/viewer-logons.webp)

Windows logons under the current filters, for following an account across hosts, with a
sticky jump bar across collapsible sections. Each table shows up to 1,000 rows, supports
sorting, local column filters, **Clear filters**, **Export CSV**, **Show more** and row
**Copy** (no row `−` exclude), and a row opens its events in Explore (clicking a **Sessions**
row replaces the search and time range and clears **Detections only** to show that session's
activity).

| Table | Built from |
|-------|-----------|
| **Lateral movement** | Who reached which host: a source address to the host that recorded a network (3) or Remote Desktop (10) logon (4624), or a host that used explicit credentials (4648) to the target server. Local logons are left out. The graph draws the first 60 links, wider for more events; hovering or focusing a node or link isolates its connections, clicking a link opens its events in Explore, clicking a host node filters the table to that host, and the legend toggles each link kind |
| **Logons and failures** | 4624 and 4625 by host, account, logon type and source, failures first, with named logon types and failure reasons (`SubStatus`, or `Status`) |
| **Explicit credentials** | 4648: a process on one host using another account's credentials, with the target server |
| **Sessions** | Each logon with its logoff (4634, 4647) on the same host and logon ID, and its length. A session's host opens its activity: the events carrying its logon ID until logoff |
| **Remote Desktop** | RemoteConnectionManager 1149, LocalSessionManager 21, 22, 24, 25, and Security 4778, 4779, one row per kind |

- **Special privileges** shows what 4672 granted a session (`SeDebugPrivilege` marks an
  administrator logon). A 4672 counts when it is on the same host and logon ID, at most
  5 s before the logon or 2 s after it. Filter the column with `*` for privileged sessions.
- **Remote logon types only** keeps types 3 and 10 (in **Logons and failures** and
  **Sessions**); **Hide computer accounts** drops names ending in `$` (in **Lateral
  movement**, **Logons and failures** and **Sessions**). Both are off by default.
- Tables and columns whose fields the package lacks say so, or are left out.

### Processes

![The Processes view, filtered to high and critical detections](pics/viewer-processes.webp)

Process starts as a tree — Sysmon event 1 (Windows or Linux) and Security event 4688 —
with image, command line, PID, user, host, start time and highest detection. The first
20,000 matching starts show; their ancestors are added as dimmed italic rows for context (up
to 5,000 ancestors and 64 generations), so a search for `whoami.exe` still shows the shell
that started it. Collapsed nodes show a subtree rollup (`+N` descendants and a dot coloured
by the highest descendant detection). The toolbar filters the tree by image, command line,
PID, user or host (restoring the previous expansion when cleared) and provides **Expand
all**, **Collapse all**, **Expand detected branches** and **Next detection**.

A start links to its parent by `ParentProcessGuid` when it names one. Otherwise the parent
is the latest earlier start of the parent PID on the same host (`ParentProcessId` in Sysmon,
`ProcessId` in event 4688). Links are made across every start in the package, so a filter
never changes who started what.

The **Activity** column counts what Sysmon recorded under each `ProcessGuid` across the
package: network connections (3), DNS queries (22), files created (11) and registry changes
(12–14). A selected process with a `ProcessGuid` gets **Events of this process** plus a
button for each non-zero activity kind, replacing the search, time range and **Detections
only** to open those events in Explore; the event drawer shows the same counts under
**Process activity**.

### SQL

A console over the package's tables: see [The SQL console](#the-sql-console).

## Search grammar

| Search | Meaning |
|--------|---------|
| `powershell` | Any field contains the word, in any case |
| `"net user"` | Any field contains the phrase |
| `EventID:4624` | A field equals a value, in any case |
| `Image:*\cmd.exe` | `*` matches any characters, outside quotes |
| `CommandLine:*"net user"*` | A `*` right beside the quotes matches any characters there, so a field can contain a phrase |
| `EventID:>4600` | Numeric fields compare with `>`, `>=`, `<` and `<=` |
| `-Channel:Security` | Leave matches out; events without the field stay in |
| `a OR b` | Either term. Terms side by side must both match |
| `(a OR b) c` | Parentheses group terms |
| `"level":error` | Quote a field name that clashes with a shortcut |

| Shortcut | Example | Matches |
|----------|---------|---------|
| `rule:` | `rule:*powershell*` | Events a rule matched, by title or id |
| `rulekey:` | `rulekey:"Encoded PowerShell"` | Events of one rule as Detections groups it |
| `level:` | `level:>=high` | Events by highest detection level; `level:<informational` for rules without one |
| `tactic:` | `tactic:persistence` | Events detected under an ATT&CK tactic |
| `technique:` | `technique:T1059` | Events detected under a technique, sub-techniques included |
| `weekday:` | `weekday:sat` | Events on a weekday (UTC): `mon`, `monday`, or `1` to `7` |
| `hour:` | `hour:>=22` | Events in an hour of the day (UTC), 0 to 23 |
| `host:` | `host:DC01` | Events from a host, whichever host field holds it |
| `user:` | `user:administrator` | Events naming an account, whichever user field holds it |
| `uids:` | `uids:4294967297,4294967301` | Events by their ids in the package (`_zl_uid`), up to 1,000, as the SQL console opens them |

- Field names ignore case; an unknown one is refused with the nearest names. Values may
  hold colons, so paths, times and IPv6 addresses need no quotes.
- Inside quotes, `\"` is a quote and `\\` a backslash; other backslashes stay as typed, so
  Windows paths work. `*` is a wildcard only outside quotes, so `Field:*"x"*` contains `x`;
  to find quote marks, escape them inside the quotes: `Field:*"\"x\""*`.
- The first bare-word search loads the packaged full-text index and shows its progress.
  Later searches reuse it. When the package omits the index, bare words scan every
  column. A field search such as `CommandLine:*mimikatz*` reads just that field.
- A search that does not parse is not applied, and the bar says where it fails. One that
  arrives through a link and does not parse matches nothing, never everything.

## The SQL console

The SQL view runs one query at a time over these tables:

| Table | One row per | Columns |
|-------|-------------|---------|
| `events` | event | `_zl_uid` (the event's id), `_zl_part`, `_zl_time` (UTC timestamp, NULL when unreadable), `_zl_spelling`, then every field of the run |
| `rules` | ruleset entry that matched | `rule_idx`, `key`, `id`, `title`, `level`, `level_rank`, `description`, `falsepositives`, `tags`, `tactics`, `techniques`, `sigmafile`, `result_type`, `count`, `linked`, `unlinked`, `alert_count`, `event_count` |
| `hits` | rule and event it matched | `rule_idx`, `_zl_uid` |
| `alerts` | correlation alert | `alert_idx`, `rule_idx`, `_zl_part`, `alert_id`, `group_keys`, `occurrence_time`, `window_start`, `window_end`, `metric_name`, `metric_value`, `event_count`, `child_alert_ids` |
| `alert_events` | evidence event of an alert | `alert_idx`, `_zl_uid`, `ord` |
| `explore` | event, in time order; only with `--package-explore-index` | `_zl_uid`, `_zl_time`, the host, channel and EventID fields, then the row's position as `file_row_number` and `_zl_pos` |

```sql
-- Hosts by events with detections
SELECT Computer, count(*) AS events, count(h._zl_uid) AS detected
FROM events e LEFT JOIN (SELECT DISTINCT _zl_uid FROM hits) h USING (_zl_uid)
GROUP BY Computer ORDER BY detected DESC

-- The events of PowerShell rules, earliest first
SELECT e._zl_time, r.title, e.Computer, e.CommandLine
FROM hits h JOIN rules r USING (rule_idx) JOIN events e USING (_zl_uid)
WHERE r.title ILIKE '%powershell%'
ORDER BY e._zl_time
```

- One `SELECT` at a time (with `WITH`, `VALUES` and FROM-first forms), or `DESCRIBE` or
  `SHOW`. Anything else — a second statement, `CREATE`, `INSERT`, `ATTACH`, `COPY`, `SET`,
  `PRAGMA` — is refused, and the package's tables cannot change.
- Values come back as text, so 64-bit integers stay exact. At most 10,000 rows show;
  **Export CSV** and **Export JSON** save them. Click a cell value to inspect and copy it.
- A result with a `_zl_uid` column opens its events. Each id is a link to its event, and
  **Open in Explore** lists the result's events with a `uids:` search. It opens up to 1,000 events,
  and only when every row of the result is shown.
- Each result column sorts on a click and has a filter cell with the [column filter](#explore)
  syntax: numbers compare as numbers, everything else as the text shown. Filters and sorts
  run in the engine over every row of the query, not only the 10,000 shown, and a new query
  starts without them.
- The page's filters do not apply here: write them in SQL. **Snippets…** inserts sample
  queries, **History** recalls earlier ones, `Ctrl`/`⌘` + `Enter` runs the query, and
  **Tables** lists the columns of the five core tables (`events`, `rules`, `hits`, `alerts`,
  `alert_events`) with a search box (`explore` is queryable when built, though not listed
  there).

## For developers

Building, testing and updating the viewer are covered in
[CONTRIBUTING.md](https://github.com/wagga40/Zircolite/blob/master/CONTRIBUTING.md#working-on-the-zircolite-viewer).
[Internals → Package pipeline](Internals.md#package-pipeline) describes how a package is
written and read.
