# Zircolite Viewer

`--package` writes one zip holding **every event** of a run, not only the matched ones, with the
detections and correlation alerts linked to them. Extract it and open `index.html`: the Zircolite
Viewer runs in the browser, offline, with nothing to install. Its content security policy forbids
any network request.

It is tested in current Chromium and Firefox. On large packages, Chromium browsers and Safari
answer faster than Firefox.

![The Overview of a package](pics/viewer-overview.webp)

## Making a package

```shell
python3 zircolite.py --events logs/ --package
python3 zircolite.py --events logs/ --package --package-dir /cases/host1
```

`--package` (`-G`) writes `zircolite-package-<RAND>.zip` to the working directory, or to
`--package-dir`, which must exist. In a [run configuration](Usage.md#yaml-configuration)
the keys are `output.package` and `output.package_dir`.

`--package-explore-index` (`output.package_explore_index`) implies `--package` and adds a
chronological index of times, hosts, channels and EventIDs. Paging through Explore and filtering on
those fields get faster on large packages, for a slightly larger zip
([figures](Benchmark.md#packages-and-the-viewer)).

- **Every event is kept.** The [event filter](Advanced.md#early-event-filtering) is off for the
  run. The time and file filters still apply: use them to make a smaller package.
- **It is written even when no rule matched**, beside the usual detections output.
- **Problems surface early.** The destination, the viewer files and duckdb are checked before any
  log is read. Nothing is ever downloaded.
- **A package is whole or absent.** It is assembled in a temporary directory inside the
  destination, which needs room for a [copy of the events](Internals.md#stage-1-the-spool),
  and moved into place when complete. If that fails, Zircolite exits `1` once the detections are
  written.
- **The command line is not recorded**, so an archive password cannot leak into it.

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

The page cannot run from inside the zip, because it loads the files beside it. It checks the size
of every file and the number of events and matches, so a truncated package is reported, never shown
incomplete.

All times are UTC; `--timezone` applies to the [`--timeline` file](Usage.md#timeline), not to the
Viewer.

**Filters.** The search box, the time range and **Detections only** (events at least one rule
matched) apply to every view, unless a view says otherwise. Each filter shows as a chip you can
remove. The filters, the view, the columns and the open event live in the page's address, so
**Back** steps through an investigation and a bookmark reopens it.

**Slow queries.** The foot of the view says what is running and for how long. **Stop** cancels
every query; **Run again** restarts them.

**Run details** shows the run summary and its warnings: a `--limit`, narrowed time bounds, inputs
read in part, a missing full-text index.

| Key | Action |
|-----|--------|
| `/` | Search |
| `?` | Search help |
| `Esc` | Close what is on top |
| `j`, `k`, `Enter` | Next event, previous event, open it, in Explore |

**The event drawer.** Clicking an event anywhere opens it: the rules that matched it, then its
fields in groups. Each value can be filtered for (+), filtered out (−), added as a column or
copied. **Events on _host_ within 5 minutes** shows what happened around the event. **Show in all
events** goes further: it clears the filters and scrolls the full table to the event, whatever
filter found it. **Back** restores the filters.

**Decode** appears on a value that holds encoded text: PowerShell encoded commands, Base64
(gzip and deflate included), URL escapes and hex, three levels deep. Results show as plain text,
up to 64 KiB. A payload that breaks off is marked **cut short**.

> [!NOTE]
> Logs come from the attacker's host, so decoding is bounded per value: 16 decodings, 4 MiB
> unpacked in total, the first 512 KiB searched. A decoding that hits a limit says which.

## The views

### Overview

Tiles for each severity level, events and detections over time, ATT&CK tactics, the top rules,
hosts and users, and the run's warnings. Every entry opens Explore filtered to it. Drag across the
histogram to set the time range; `Esc` clears it.

### Detections

![The Detections view, dark theme](pics/viewer-detections.webp)

The rules that matched, from critical down, with the events each matched under the current
filters. Ruleset entries of one rule (one Sigma id, or one title when there is none) form one row.
Open a row for the description, false positives, techniques and tags, and from there open its
events, add the rule to the search or exclude it.

A correlation rule also lists its first 200 alerts for the whole package, each with its group
keys, metric, time window and up to 500 evidence events.

### Explore

Every event that matches the filters, in time order, beneath a histogram: drag across it to zoom.
The **Fields** panel lists every field with its coverage and ten most frequent values, and turns
any of them into a column or a filter. Right-click a cell to copy or filter its value. **UTC
range…** accepts a typed range such as `2026-03-14 14:00..2026-03-14 14:30` or `>=start <end`.

**Export CSV** writes the time, the level and the shown columns, for up to 500,000 events, with
spreadsheet formulas defused. **Export JSON** writes every field, for up to 100,000 events. Both
stop at 400 MB.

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

A whole number is an exact match even in a column stored as text; `*4624*` finds the digits
anywhere. `!` leaves matches out because `-` starts values analysts look for, such as `-enc`.

The funnel beside a column name opens a menu with the sort, the same filters as a form, and the
column's values. Tick several and choose **Show only these** or **Leave these out**. **Rarest
first** lists the least frequent values first, where unusual activity tends to be.

Every column filter is ordinary search text (`CommandLine:*"net user"*`), so it shows in the
search box, stays in the link and applies to every view.

**Sorting and columns.** Click a column's name to sort, again to reverse, and **Time (UTC)** to
return to time order. Text sorts by its first 128 characters, ignoring case. Drag a name to move a
column, or its edge to resize it. When the results hold one kind of event, such as Security 4624 or
Sysmon 1, **Columns for…** shows the fields that tell those events apart.

### Timeline

![The Timeline: one lane per ATT&CK tactic, each mark coloured by its highest detection level](pics/viewer-timeline.webp)

Detections over time, one lane per ATT&CK tactic in attack order, plus one for rules without a
tactic. Each mark takes the colour of its highest level and opens its earliest event. Clicking a
lane or a level in the legend filters the search.

The visible window becomes the page's time range. Zoom with `Shift`-drag, a double click, `+`, `-`
or `Ctrl`/`⌘` + wheel, move with the arrow keys, step through marks with `[` and `]`, and reset with
`0`.

### ATT&CK

![The ATT&CK view](pics/viewer-attack.webp)

The ATT&CK matrix, shaded by events with detections: only the **Detected techniques**, or the
**Full matrix**. **Export Navigator JSON** saves the detected layer. Tags the bundled catalogue does
not list as active are shown apart as **revoked**, **retired** or **unknown**. A weekday-by-hour
heatmap shows when detections happen.

### Entities

Hosts, users, IP addresses, processes, hashes and domains among the filtered events, with their
event counts, detection counts and first and last times: up to 500 rows, busiest first. Values are
grouped ignoring case.

Each column has a filter cell with the [column filter](#explore) syntax, such as `>=10` under
Events or `>=2021-06-03` under a time. These filters narrow the table only, never the search.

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
first, with its events, hosts, detections, and first and last times. What few events on few hosts
carry is where unusual activity tends to be.

Presets cover common stacks such as `ParentImage + Image` or `ServiceName + ImagePath`, for Sysmon
and Security 4688 alike; **Add a field** stacks any other. Values are grouped ignoring case. Events
without a stacked field are left out unless **Include missing values** is on. A row opens exactly
its events in Explore. Up to 1,000 rows show.

### Logons

![The Logons view: lateral movement drawn from source addresses to the hosts they reached, above the table of links](pics/viewer-logons.webp)

Windows logons under the current filters, for following an account across hosts. Each table shows
up to 1,000 rows, and a row opens its events in Explore.

| Table | Built from |
|-------|-----------|
| **Lateral movement** | Who reached which host: a source address to the host that recorded a network (3) or Remote Desktop (10) logon (4624), or a host that used explicit credentials (4648) to the target server. Local logons are left out. The graph draws the first 60 links, wider for more events |
| **Logons and failures** | 4624 and 4625 by host, account, logon type and source, failures first, with named logon types and failure reasons (`SubStatus`, or `Status`) |
| **Explicit credentials** | 4648: a process on one host using another account's credentials, with the target server |
| **Sessions** | Each logon with its logoff (4634, 4647) on the same host and logon ID, and its length. A session's host opens its activity: the events carrying its logon ID until logoff |
| **Remote Desktop** | RemoteConnectionManager 1149, LocalSessionManager 21, 22, 24, 25, and Security 4778, 4779, one row per kind |

- **Special privileges** shows what 4672 granted a session (`SeDebugPrivilege` marks an
  administrator logon). A 4672 counts when it is on the same host and logon ID, at most 5 s before
  the logon or 2 s after it. Filter the column with `*` for privileged sessions.
- **Remote logon types only** keeps types 3 and 10, and **Hide computer accounts** drops names
  ending in `$`. Both are off by default.
- Opening a session replaces the search and time range with that session's activity.

### Processes

![The Processes view, filtered to high and critical detections](pics/viewer-processes.webp)

Process starts as a tree, from Sysmon event 1 (Windows or Linux) and Security event 4688. The first
20,000 matching starts show, with their ancestors dimmed for context, so a search for `whoami.exe`
still shows the shell that started it. A collapsed node shows how many descendants it hides and
their highest detection; **Next detection** jumps from one to the next.

A start links to its parent by `ParentProcessGuid`, or else to the latest earlier start of the
parent PID on the same host. Links are made across the whole package, so a filter never changes who
started what.

The **Activity** column counts what Sysmon recorded under each `ProcessGuid`: network connections
(3), DNS queries (22), files created (11) and registry changes (12–14). Select a process to open
those events in Explore.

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
- The first bare-word search loads the package's full-text index; later ones reuse it. Without the
  index, bare words scan every column. A field search such as `CommandLine:*mimikatz*` reads just
  that field.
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
- Values come back as text, so 64-bit integers stay exact. At most 10,000 rows show; **Export CSV**
  and **Export JSON** save them.
- In a result with a `_zl_uid` column, each id links to its event, and **Open in Explore** lists the
  result's events, up to 1,000.
- Each result column sorts and filters with the [column filter](#explore) syntax, over every row of
  the query, not only the 10,000 shown.
- The page's filters do not apply here: write them in SQL. **Snippets…** inserts sample queries,
  **Tables** lists the columns, and `Ctrl`/`⌘` + `Enter` runs the query.

## For developers

Building, testing and updating the viewer are covered in
[CONTRIBUTING.md](https://github.com/wagga40/Zircolite/blob/master/CONTRIBUTING.md#working-on-the-zircolite-viewer).
[Internals → Package pipeline](Internals.md#package-pipeline) describes how a package is
written and read.
