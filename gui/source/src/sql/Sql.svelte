<script lang="ts">
  import { onDestroy } from 'svelte';
  import type { Db } from '../engine/db';
  import type { Manifest } from '../engine/manifest';
  import type { Schema } from '../engine/schema';
  import { ident } from '../engine/sql';
  import { csvLine } from '../explore/export';
  import type { QueryState } from '../state/query.svelte';
  import { view } from '../state/view.svelte';
  import { holdStop, run, runAgain, stopAll } from '../state/run.svelte';
  import { copyText } from '../ui/clipboard';
  import { download } from '../ui/download';
  import { formatCount } from '../ui/format';
  import { Panel } from '../ui/panel.svelte';
  import Placeholder from '../ui/Placeholder.svelte';
  import { ownScope } from '../ui/scope';
  import { windowOf } from '../ui/virtual';
  import FilterCell from '../ui/FilterCell.svelte';
  import { applyLocalCell, cellHint, localCellText, type LocalSort, localSchema, localWhere, sortClause } from '../ui/localFilters';
  import { type Column, columnWidths, consoleColumns, eventIds, numericType, type Result, runQuery, SQL_ROW_LIMIT, TABLES_SQL } from './console';
  import { recordSqlHistory, sqlDraft } from './draft.svelte';

  let { db: page, schema, manifest, query }: { db: Db; schema: Schema; manifest: Manifest; query: QueryState } = $props();
  // svelte-ignore state_referenced_locally
  const db = ownScope(page, 'sql');
  const ROW = 28;
  // The header holds each column's name over its filter cell.
  const HEAD = 62;
  const JSON_NUMBER = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$/;

  const result = new Panel<Result>(false);
  // The Stop beside Run stands for the page's while it shows.
  $effect(() => {
    if (result.slot.pending) return holdStop();
  });
  const tables = new Panel<{ table: string; columns: { name: string; type: string }[] }[]>();
  let editor = $state<HTMLTextAreaElement>();
  let gridEl = $state<HTMLElement>();
  let scrollTop = $state(0);
  let height = $state(0);
  let tablesOpen = $state(typeof window !== 'undefined' ? window.innerWidth >= 1100 : false);
  let schemaFilter = $state('');
  let elapsedMs = $state<number | null>(null);
  let inspected = $state<{ column: string; value: string } | null>(null);
  let copiedInspected = $state(false);
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;

  onDestroy(() => clearTimeout(copiedTimer));

  $effect(() => {
    void run.generation;
    tables.load(async () => {
      const rows = await db.rows<{ t: string; c: string; type: string }>(TABLES_SQL, { lane: 'tables' });
      const grouped = new Map<string, { name: string; type: string }[]>();
      for (const row of rows) {
        let list = grouped.get(row.t);
        if (!list) {
          list = [];
          grouped.set(row.t, list);
        }
        list.push({ name: row.c, type: row.type });
      }
      return [...grouped].map(([table, columns]) => ({ table, columns }));
    });
  });

  // Anything but plain lowercase snake case is quoted: that covers reserved words such as Group and Order.
  const name = (text: string) => (/^[a-z_][a-z0-9_]*$/.test(text) && !RESERVED.has(text) ? text : ident(text));
  const RESERVED = new Set(['all', 'and', 'as', 'asc', 'between', 'by', 'case', 'check', 'column', 'create', 'default', 'desc', 'distinct', 'else', 'end', 'from', 'group', 'having', 'in', 'is', 'join', 'like', 'limit', 'not', 'null', 'on', 'or', 'order', 'select', 'table', 'then', 'union', 'using', 'when', 'where', 'with']);

  const firstField = (candidates: string[]) => candidates.map((c) => schema.find(c)).find((f) => f !== undefined)?.name ?? null;

  const snippets = $derived.by(() => {
    const host = firstField(['Computer', 'Hostname', 'host']);
    const channel = firstField(['Channel']);
    const eventId = firstField(['EventID', 'event_id']);
    const image = firstField(['Image', 'NewProcessName']);
    const cmd = firstField(['CommandLine']);
    const dstIp = firstField(['DestinationIp', 'DstIp']);
    const dstPort = firstField(['DestinationPort', 'DstPort']);
    const list: { id: string; label: string; sql: string }[] = [
      {
        id: 'top-detected',
        label: 'Top 50 detected events',
        sql: `SELECT e._zl_uid, e._zl_time${host ? `, e.${name(host)}` : ''}, r.level, r.title\nFROM hits h\nJOIN rules r USING (rule_idx)\nJOIN events e USING (_zl_uid)\nORDER BY r.level_rank DESC, e._zl_time DESC NULLS LAST\nLIMIT 50`,
      },
      {
        id: 'top-rules',
        label: 'Top rules by event count',
        sql: 'SELECT r.title, r.level, count(DISTINCT h._zl_uid) AS events\nFROM hits h JOIN rules r USING (rule_idx)\nGROUP BY r.title, r.level\nORDER BY events DESC\nLIMIT 25',
      },
      {
        id: 'alert-evidence',
        label: 'Alert evidence join',
        sql: `SELECT a.alert_idx, r.title, a.occurrence_time, ae._zl_uid${host ? `, e.${name(host)}` : ''}${eventId ? `, e.${name(eventId)}` : ''}\nFROM alerts a\nJOIN rules r USING (rule_idx)\nJOIN alert_events ae USING (alert_idx)\nJOIN events e USING (_zl_uid)\nORDER BY a.occurrence_time NULLS LAST, ae.ord\nLIMIT 100`,
      },
    ];
    if (channel && eventId) {
      list.splice(1, 0, {
        id: 'channel-eventid',
        label: 'Events by Channel & EventID',
        sql: `SELECT ${name(channel)}, ${name(eventId)}, count(*) AS events\nFROM events\nGROUP BY ALL\nORDER BY events DESC\nLIMIT 50`,
      });
    }
    if (image) {
      list.push({
        id: 'proc-summary',
        label: 'Process creation summary',
        sql: `SELECT ${name(image)}${cmd ? `, ${name(cmd)}` : ''}, count(*) AS starts\nFROM events\nWHERE ${name(image)} IS NOT NULL\nGROUP BY ALL\nORDER BY starts DESC\nLIMIT 50`,
      });
    }
    if (dstIp) {
      list.push({
        id: 'net-dest',
        label: 'Network connections by destination',
        sql: `SELECT ${name(dstIp)}${dstPort ? `, ${name(dstPort)}` : ''}, count(*) AS conns\nFROM events\nWHERE ${name(dstIp)} IS NOT NULL\nGROUP BY ALL\nORDER BY conns DESC\nLIMIT 50`,
      });
    }
    return list;
  });

  const filteredTables = $derived.by(() => {
    const list = tables.slot.data ?? [];
    const needle = schemaFilter.trim().toLowerCase();
    if (!needle) return list;
    return list.flatMap((t) => {
      if (t.table.toLowerCase().includes(needle)) return [t];
      const cols = t.columns.filter((c) => c.name.toLowerCase().includes(needle) || c.type.toLowerCase().includes(needle));
      return cols.length ? [{ table: t.table, columns: cols }] : [];
    });
  });

  // The query last run, whose results the column filters narrow; a new query starts with none.
  let ran = $state<{ text: string; columns: Column[] } | null>(null);
  let filters = $state('');
  let sort = $state<LocalSort | null>(null);
  let cellProblem = $state<string | null>(null);
  const local = $derived(ran ? consoleColumns(ran.columns) : []);
  const localColumns = $derived(localSchema(local));

  function load(text: string, knownColumns?: Column[]): void {
    run.stopped = false;
    const narrow = filters || sort ? { filter: localWhere(filters, localColumns), order: sortClause(sort, []) } : null;
    const started = performance.now();
    // Never cached: the same text is asked again on purpose, and the console's queries are the person's own.
    // The logging reset runs on the page, outside this view's scope, so it still runs after a stop or once the
    // view is gone; its own lane means it replaces nothing but an earlier reset.
    result.load(async () => {
      const answer = await runQuery(
        (sql) => db.rows(sql, { lane: 'run', cache: false }),
        text,
        (sql) => page.rows(sql, { lane: 'sql-logging', cache: false }),
        narrow,
        knownColumns,
      );
      elapsedMs = performance.now() - started;
      ran = { text, columns: answer.columns };
      return answer;
    });
  }

  function execute(): void {
    filters = '';
    sort = null;
    cellProblem = null;
    inspected = null;
    ran = null;
    elapsedMs = null;
    scrollTop = 0;
    if (gridEl) gridEl.scrollTop = 0;
    recordSqlHistory(sqlDraft.text);
    load(sqlDraft.text);
  }

  function applySnippet(event: Event): void {
    const select = event.currentTarget as HTMLSelectElement;
    const found = snippets.find((s) => s.id === select.value);
    select.value = '';
    if (!found) return;
    sqlDraft.text = found.sql;
    queueMicrotask(() => editor?.focus());
  }

  function applyHistory(event: Event): void {
    const select = event.currentTarget as HTMLSelectElement;
    const index = Number(select.value);
    select.value = '';
    if (!Number.isInteger(index) || index < 0 || index >= sqlDraft.history.length) return;
    sqlDraft.text = sqlDraft.history[index];
    queueMicrotask(() => editor?.focus());
  }

  function applyCell(i: number, typed: string): string | null {
    if (!ran) return null;
    const applied = applyLocalCell(filters, local[i], typed, localColumns);
    if ('problem' in applied) return applied.problem;
    filters = applied.query;
    load(ran.text, ran.columns);
    return null;
  }

  function sortBy(i: number): void {
    if (!ran) return;
    const column = local[i].name;
    sort = sort?.column === column ? { column, desc: !sort.desc } : { column, desc: false };
    load(ran.text, ran.columns);
  }

  function ariaSort(i: number): 'ascending' | 'descending' | undefined {
    return sort?.column === `c${i}` ? (sort.desc ? 'descending' : 'ascending') : undefined;
  }

  function onkeydown(event: KeyboardEvent): void {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      // As the Run button: a run in progress is stopped with Stop, not replaced by a keystroke.
      if (!result.slot.pending) execute();
    }
  }

  function insert(text: string): void {
    if (!editor) return;
    const start = editor.selectionStart ?? sqlDraft.text.length;
    const end = editor.selectionEnd ?? start;
    sqlDraft.text = sqlDraft.text.slice(0, start) + text + sqlDraft.text.slice(end);
    const caret = start + text.length;
    queueMicrotask(() => {
      editor?.focus();
      editor?.setSelectionRange(caret, caret);
    });
  }

  async function copyInspectedValue(): Promise<void> {
    if (!inspected) return;
    if (await copyText(inspected.value)) {
      copiedInspected = true;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => { copiedInspected = false; }, 1500);
    }
  }

  const data = $derived(result.slot.data);
  const win = $derived(windowOf(scrollTop, Math.max(0, height - HEAD), data?.rows.length ?? 0, ROW));

  const widths = $derived(data ? columnWidths(data.columns, data.rows) : []);
  const numeric = $derived(data ? data.columns.map((c) => numericType(c.type)) : []);
  const total = $derived(widths.reduce((sum, w) => sum + w, 0));

  // A result naming events by _zl_uid opens them: one in the event view, all of them in Explore.
  const ids = $derived(data ? eventIds(data) : null);

  function openInExplore(): void {
    if (!ids || !('uids' in ids)) return;
    view.q = `uids:${ids.uids.join(',')}`;
    view.t = null;
    view.d = false;
    view.route = 'explore';
  }

  function exportCsv(): void {
    if (!data) return;
    download('zircolite-query.csv', ['\uFEFF', csvLine(data.columns.map((c) => c.name)), ...data.rows.map((row) => csvLine(row, numeric))], 'text/csv;charset=utf-8');
  }

  function exportJson(): void {
    if (!data) return;
    const seen = new Map<string, number>();
    const keys = data.columns.map((c) => {
      const n = (seen.get(c.name) ?? 0) + 1;
      seen.set(c.name, n);
      return JSON.stringify(n === 1 ? c.name : `${c.name}_${n}`);
    });
    const lines = data.rows.map((row) => {
      const pairs = row.map((cell, j) => {
        if (cell === null) return `${keys[j]}:null`;
        const val = numeric[j] && JSON_NUMBER.test(cell) ? cell : JSON.stringify(cell);
        return `${keys[j]}:${val}`;
      });
      return `  {${pairs.join(', ')}}`;
    });
    download('zircolite-query.json', [`[\n${lines.join(',\n')}\n]\n`], 'application/json;charset=utf-8');
  }

  const singleLine = (s: string) => s.replace(/\s+/g, ' ').trim().slice(0, 72);
</script>

<main class="sql">
  <header>
    <h1 tabindex="-1">SQL</h1>
    <p class="note">One SELECT at a time over events, rules, hits, alerts and alert_events. The package's tables cannot change.</p>
  </header>
  <div class="top">
    <div class="edit">
      <label class="visually-hidden" for="sql-editor">SQL query</label>
      <textarea id="sql-editor" bind:this={editor} bind:value={sqlDraft.text} rows="8" spellcheck="false" autocomplete="off" {onkeydown}></textarea>
      <div class="actions">
        <button type="button" onclick={execute} disabled={result.slot.pending}>Run</button>
        <span class="hint">Ctrl or ⌘ with Enter runs it.</span>
        <select class="picker" aria-label="Snippets" value="" onchange={applySnippet}>
          <option value="">Snippets…</option>
          {#each snippets as snippet (snippet.id)}
            <option value={snippet.id}>{snippet.label}</option>
          {/each}
        </select>
        <select class="picker" aria-label="History" value="" disabled={sqlDraft.history.length === 0} onchange={applyHistory}>
          <option value="">History ({sqlDraft.history.length})</option>
          {#each sqlDraft.history as item, idx (item)}
            <option value={idx}>{singleLine(item)}</option>
          {/each}
        </select>
        {#if result.slot.pending}<button type="button" onclick={() => stopAll(db)}>Stop</button>{/if}
        <button type="button" disabled={!data || data.rows.length === 0} onclick={exportCsv}>Export CSV</button>
        <button type="button" disabled={!data || data.rows.length === 0} onclick={exportJson}>Export JSON</button>
        {#if ids}
          <button type="button" disabled={'problem' in ids || result.slot.pending} onclick={openInExplore}
            title={'problem' in ids ? ids.problem : 'Open the events of these rows in Explore'}>Open in Explore</button>
        {/if}
      </div>
    </div>
    <details class="tables" bind:open={tablesOpen}>
      <summary>Tables</summary>
      {#if tables.slot.data}
        <input
          type="search"
          class="schema-filter"
          aria-label="Filter tables or columns"
          placeholder="Filter tables or columns…"
          bind:value={schemaFilter}
          spellcheck="false"
          autocomplete="off"
        />
        {#each filteredTables as table (table.table)}
          <details open={schemaFilter.trim() !== ''}>
            <summary>{table.table} <span class="count">{formatCount(table.columns.length)} columns</span></summary>
            <ul>
              <li><button type="button" class="insert" onclick={() => insert(table.table)}>Insert {table.table}</button></li>
              {#each table.columns as column (column.name)}
                <li><button type="button" class="insert" title={column.type} onclick={() => insert(name(column.name))}>{column.name}</button></li>
              {/each}
            </ul>
          </details>
        {:else}
          <p class="note">No table or column matches "{schemaFilter.trim()}".</p>
        {/each}
      {:else if tables.slot.stopped}
        <p class="note" role="status">Stopped. <button type="button" onclick={runAgain}>Run again</button></p>
      {:else if tables.slot.failure}
        <p class="note failure">The tables could not be listed: {tables.slot.failure}.</p>
      {/if}
    </details>
  </div>

  <div class="meta-area">
    {#if result.slot.failure}
      <p class="note failure" role="alert">The query did not run: {result.slot.failure}.</p>
    {:else if result.slot.stopped}
      <p class="note" role="status">Stopped. <button type="button" onclick={() => { runAgain(); if (ran) load(ran.text, ran.columns); else execute(); }}>Run again</button></p>
    {:else if data}
      <p class="note" class:stale={result.slot.pending}>
        {#if data.more}
          The first {formatCount(SQL_ROW_LIMIT)} rows{filters ? ' that pass the column filters' : ''}{#if elapsedMs !== null} in {(elapsedMs / 1000).toFixed(2)} s{/if}; {filters ? 'narrow the filters' : 'add a WHERE or LIMIT'} to see others.
        {:else}
          {formatCount(data.rows.length)} {data.rows.length === 1 ? 'row' : 'rows'}{filters ? ' pass the column filters' : ''}{#if elapsedMs !== null} in {(elapsedMs / 1000).toFixed(2)} s{/if}
        {/if}
      </p>
    {/if}
    {#if cellProblem}<p class="note failure" role="alert">{cellProblem}</p>{/if}
    {#if inspected}
      <div class="inspect" role="region" aria-label="Cell value">
        <span class="inspect-col">{inspected.column}:</span>
        <code class="inspect-val">{inspected.value}</code>
        <button type="button" onclick={copyInspectedValue}>{copiedInspected ? 'Copied' : 'Copy'}</button>
        <button type="button" onclick={() => (inspected = null)}>Close</button>
      </div>
    {/if}
  </div>
  <div id="sql-result" class="grid" role="table" aria-label="Query result" aria-rowcount={(data?.rows.length ?? 0) + 1} aria-busy={result.slot.pending}
    data-rows={result.slot.pending || !data ? '' : data.rows.length} class:stale={result.slot.pending && data !== null}
    bind:this={gridEl} bind:clientHeight={height} onscroll={(e) => (scrollTop = e.currentTarget.scrollTop)}>
    {#if result.slot.pending && !data}
      <div class="waiting"><Placeholder label="Running the query" lines={6} /></div>
    {:else if data}
      <div class="head" role="row" aria-rowindex="1" style:width={`${total}ch`}>
        {#each data.columns as column, i (i)}
          <span role="columnheader" class:num={numeric[i]} style:width={`${widths[i]}ch`} aria-sort={ariaSort(i)}>
            <button type="button" class="sort" title={`${column.name} (${column.type}): sort by it`} aria-label={`Sort by ${column.name}`}
              disabled={!ran} onclick={() => sortBy(i)}>{column.name}{ariaSort(i) === 'descending' ? ' ↓' : ariaSort(i) === 'ascending' ? ' ↑' : ''}</button>
            {#if ran && local[i]}
              <FilterCell label={column.name} text={localCellText(filters, local[i])} apply={(typed) => applyCell(i, typed)}
                onclear={() => applyCell(i, '')} onproblem={(problem) => (cellProblem = problem)} hint={cellHint(local[i].type)} />
            {/if}
          </span>
        {/each}
      </div>
      <div class="spacer" style:height={`${data.rows.length * ROW}px`} style:width={`${total}ch`}>
        {#each data.rows.slice(win.first, win.first + win.count) as row, i (win.first + i)}
          <div class="row" role="row" aria-rowindex={win.first + i + 2} style:top={`${(win.first + i) * ROW}px`} style:width={`${total}ch`}>
            {#each row as cell, j (j)}
              <!-- svelte-ignore a11y_click_events_have_key_events, a11y_interactive_supports_focus -->
              <span
                role="cell"
                class:num={numeric[j]}
                class:null={cell === null}
                style:width={`${widths[j]}ch`}
                title={cell ?? 'NULL'}
                aria-label={cell === null ? 'null value' : undefined}
                onclick={(e) => {
                  if ((e.target as Element).closest('button') || cell === null) return;
                  inspected = { column: data.columns[j].name, value: cell };
                  copiedInspected = false;
                }}
              >
                {#if ids?.column === j && cell !== null && /^\d+$/.test(cell)}<button type="button" class="event" aria-label={`Open event ${cell}`} onclick={() => (view.uid = Number(cell))}>{cell}</button>{:else}{cell ?? 'NULL'}{/if}
              </span>
            {/each}
          </div>
        {/each}
      </div>
    {/if}
  </div>
</main>

<style>
  .sql { display: grid; grid-template-rows: auto auto auto minmax(0, 1fr); min-height: 0; padding: 16px 24px 0; background: var(--paper); min-width: 0; }
  header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 16px; }
  h1 { margin: 0; font-size: var(--t-18); }
  .note { margin: 6px 0; color: var(--ink-2); font-size: var(--t-13); }
  .failure { color: var(--danger); }
  .top { display: grid; grid-template-columns: minmax(0, 1fr) 280px; gap: 16px; align-items: start; }
  textarea { width: 100%; min-height: 8lh; resize: vertical; font: 400 var(--t-13) / 1.5 var(--mono); color: var(--ink); background: var(--panel); border: 1px solid var(--rule); border-radius: var(--radius); padding: 8px 10px; box-sizing: border-box; }
  .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 6px 0; }
  .actions button, .note button, .inspect button { min-height: 28px; padding: 3px 10px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); cursor: pointer; color: var(--ink); font-size: var(--t-13); }
  .actions button:hover:not(:disabled), .inspect button:hover { border-color: var(--signal); }
  .actions button:disabled { opacity: 0.5; cursor: default; }
  .picker { min-height: 28px; max-width: 220px; padding: 2px 6px; background: var(--paper); color: var(--ink); border: 1px solid var(--rule); border-radius: var(--radius); font-size: var(--t-13); }
  .picker:disabled { opacity: 0.5; }
  .hint { color: var(--ink-2); font-size: var(--t-12); }
  .tables { font-size: var(--t-13); max-height: 320px; overflow: auto; border: 1px solid var(--rule); border-radius: var(--radius); padding: 6px 10px; }
  .schema-filter { width: 100%; min-height: 26px; box-sizing: border-box; margin: 6px 0; padding: 2px 6px; background: var(--paper); color: var(--ink); border: 1px solid var(--rule); border-radius: var(--radius); font-size: var(--t-12); }
  .tables ul { list-style: none; margin: 0 0 6px; padding-left: 12px; }
  .insert { min-height: 24px; padding: 0; background: none; border: 0; color: var(--signal); font: 400 var(--t-12) / 1.4 var(--mono); cursor: pointer; text-align: left; }
  .count { color: var(--ink-2); font-size: var(--t-12); }
  .meta-area { display: grid; gap: 4px; }
  .inspect { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 6px 10px; margin-bottom: 4px; background: var(--panel); border: 1px solid var(--rule); border-radius: var(--radius); font-size: var(--t-13); }
  .inspect-col { font-weight: 600; color: var(--ink-2); }
  .inspect-val { flex: 1 1 200px; font: 400 var(--t-12) / 1.4 var(--mono); overflow-wrap: anywhere; max-height: 120px; overflow: auto; }
  .grid { font: 400 var(--t-13) / 28px var(--mono); position: relative; overflow: auto; min-height: 200px; border-top: 1px solid var(--rule); }
  .waiting { padding: 8px 16px; max-width: 720px; font: 400 var(--t-13) / 1.4 var(--sans); }
  .head { position: sticky; top: 0; z-index: 1; display: flex; height: 62px; background: var(--panel); border-bottom: 1px solid var(--rule); }
  .head > span, .row span { flex: none; padding: 0 8px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; box-sizing: border-box; font: 400 var(--t-13) / 28px var(--mono); }
  .head > span { display: grid; grid-template-rows: 30px 28px; align-items: center; }
  .head .sort { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; padding: 0; background: none; border: 0; font: 600 var(--t-13) / 28px var(--mono);
    color: var(--ink); cursor: pointer; text-align: inherit; }
  .spacer { position: relative; }
  .row { position: absolute; left: 0; display: flex; height: 28px; border-bottom: 1px solid color-mix(in srgb, var(--rule) 50%, transparent); }
  .row:hover { background: color-mix(in srgb, var(--signal) 6%, transparent); }
  .row span { cursor: pointer; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .null { color: var(--ink-2); font-style: italic; }
  .event { padding: 0; background: none; border: 0; color: var(--signal); font: inherit; cursor: pointer; text-decoration: underline dotted; }
  .stale { opacity: 0.5; }
  .visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  @media (max-width: 1100px) {
    .top { grid-template-columns: minmax(0, 1fr); }
  }
  @media (max-width: 720px) {
    .sql { padding: 12px 12px 0; }
  }
</style>
