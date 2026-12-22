<script lang="ts">
  import { tick, untrack } from 'svelte';
  import type { Db } from '../engine/db';
  import { levelInk } from '../engine/levels';
  import type { Manifest } from '../engine/manifest';
  import type { Schema } from '../engine/schema';
  import { levelLabel } from '../detections/rules';
  import { fieldTerm } from '../search/edit';
  import type { QueryState } from '../state/query.svelte';
  import { run, runAgain } from '../state/run.svelte';
  import { view } from '../state/view.svelte';
  import { formatCount, isoTime } from '../ui/format';
  import { Panel } from '../ui/panel.svelte';
  import Placeholder from '../ui/Placeholder.svelte';
  import { ownScope } from '../ui/scope';
  import { windowOf } from '../ui/virtual';
  import { ACTIVITY, type Activity, activitySummary, activityTerms } from './activity';
  import { ANCESTOR_DEPTH, ANCESTOR_LIMIT, creationPredicate, keepAncestors, PROCESS_LIMIT, processTreeSql } from './processes';
  import {
    basename, buildForest, cutRoots, detectedBranches, filterForest, type Process, type RawProcess, type Row, toProcess,
    visibleAncestor, visibleRows, withChildren,
  } from './tree';

  let { db: page, schema, manifest, query }: { db: Db; schema: Schema; manifest: Manifest; query: QueryState } = $props();
  // svelte-ignore state_referenced_locally
  const db = ownScope(page, 'processes');
  const ROW = 28;
  // The sticky column header sits in the scroller above the rows, so it covers this much of the viewport.
  const HEAD = 28;
  const MAX_INDENT_DEPTH = 10;

  interface Tree { roots: Process[]; starts: number; shown: number; context: number; capped: boolean; cut: number; nodes: number }
  const tree = new Panel<Tree>();
  const findable = $derived(creationPredicate(schema) !== null);
  const guidField = $derived(schema.find('ProcessGuid'));
  let expanded = $state.raw<Set<number>>(new Set());
  let savedExpanded: Set<number> | null = null;
  let treeFilter = $state('');
  let wasFiltered = false;
  let lastFilter = '';
  let active = $state<number | null>(null);
  let scrollTop = $state(0);
  let height = $state(0);
  let list = $state<HTMLElement>();
  let seen: Tree | null = null;

  $effect(() => {
    void run.generation;
    const where = query.where;
    if (!findable) return;
    tree.load(async () => {
      const combined = await db.rows<RawProcess & { _zl_total: number }>(processTreeSql(schema, where) as string, { lane: 'tree' });
      const rows = combined.filter((r) => !r.context);
      const { rows: context, capped } = keepAncestors(combined.filter((r) => r.context));
      const all = [...rows, ...context];
      const roots = buildForest(all.map(toProcess));
      const cut = cutRoots(roots, new Set(all.map((r) => r._zl_uid)));
      return { roots, starts: combined[0]?._zl_total ?? 0, shown: rows.length, context: context.length, capped, cut, nodes: all.length };
    });
  });

  // A new answer opens small trees whole and large ones at their roots.
  $effect(() => {
    const data = tree.slot.data;
    if (!data || data === seen) return;
    seen = data;
    savedExpanded = null;
    wasFiltered = false;
    lastFilter = '';
    expanded = new Set(data.nodes <= 300 ? withChildren(data.roots) : data.roots.filter((r) => r.children.length).map((r) => r.uid));
    active = null;
  });

  const filterInfo = $derived.by(() => {
    const needle = treeFilter.trim();
    if (!tree.slot.data || !needle) return null;
    return filterForest(tree.slot.data.roots, needle);
  });

  // Save prior collapse state when entering a filter, expand matches on filter change, and restore when cleared.
  $effect(() => {
    const data = tree.slot.data;
    const needle = treeFilter.trim();
    if (!data) return;
    if (!needle) {
      lastFilter = '';
      if (wasFiltered) {
        wasFiltered = false;
        if (savedExpanded) {
          expanded = savedExpanded;
          savedExpanded = null;
        }
      }
      return;
    }
    if (needle === lastFilter) return;
    lastFilter = needle;
    const info = filterInfo;
    if (!info) return;
    untrack(() => {
      if (!wasFiltered) {
        savedExpanded = new Set(expanded);
        wasFiltered = true;
      }
      expanded = new Set([...(savedExpanded ?? expanded), ...info.expand]);
    });
  });

  const rows = $derived(tree.slot.data ? visibleRows(tree.slot.data.roots, expanded, filterInfo?.keep ?? null) : []);
  const win = $derived(windowOf(scrollTop, height - HEAD, rows.length, ROW));
  const index = $derived(active === null ? -1 : rows.findIndex((r) => r.process.uid === active));
  const current = $derived(index >= 0 ? rows[index].process : null);
  const detectedNodes = $derived.by(() => {
    if (!tree.slot.data) return [] as Process[];
    const out: Process[] = [];
    const stack: Process[] = [...tree.slot.data.roots].reverse();
    while (stack.length) {
      const node = stack.pop() as Process;
      if (node.hits > 0 && (!filterInfo || filterInfo.keep.has(node.uid))) out.push(node);
      for (let i = node.children.length - 1; i >= 0; i--) stack.push(node.children[i]);
    }
    return out;
  });
  const hasDetectedBranches = $derived(tree.slot.data ? detectedBranches(tree.slot.data.roots).length > 0 : false);
  // The active row is always rendered, so aria-activedescendant never names a missing element.
  const shown = $derived.by(() => {
    const out = rows.slice(win.first, win.first + win.count).map((row, i) => ({ row, at: win.first + i }));
    if (index >= 0 && (index < win.first || index >= win.first + win.count)) out.push({ row: rows[index], at: index });
    return out;
  });
  const filtered = $derived(query.where !== 'TRUE');

  function applyExpanded(next: Set<number>): void {
    if (current) active = visibleAncestor(current, next).uid;
    expanded = next;
  }

  function setExpanded(uid: number, open: boolean): void {
    const next = new Set(expanded);
    if (open) next.add(uid);
    else next.delete(uid);
    applyExpanded(next);
  }

  function focusRow(i: number): void {
    if (i < 0 || i >= rows.length) return;
    active = rows[i].process.uid;
    if (!list) return;
    const top = i * ROW;
    const room = list.clientHeight - HEAD;
    if (top < list.scrollTop) list.scrollTop = top;
    else if (top + ROW > list.scrollTop + room) list.scrollTop = top + ROW - room;
  }

  async function jumpNextDetection(): Promise<void> {
    if (!detectedNodes.length) return;
    const currentPos = active === null ? -1 : detectedNodes.findIndex((p) => p.uid === active);
    const next = detectedNodes[(currentPos + 1) % detectedNodes.length];
    const nextExpanded = new Set(expanded);
    for (let anc = next.parent; anc; anc = anc.parent) nextExpanded.add(anc.uid);
    expanded = nextExpanded;
    active = next.uid;
    await tick();
    const targetIndex = rows.findIndex((r) => r.process.uid === next.uid);
    if (targetIndex >= 0) focusRow(targetIndex);
    list?.focus();
  }

  function expandDetected(): void {
    if (!tree.slot.data) return;
    applyExpanded(new Set(detectedBranches(tree.slot.data.roots)));
  }

  function choose(row: Row): void {
    active = row.process.uid;
    // Rows take focus on click; the tree owns the keyboard, so give it back.
    list?.focus();
    view.uid = row.process.uid;
  }

  function onkeydown(event: KeyboardEvent): void {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (!rows.length || (event.target as Element) !== list) return;
    // Nothing active yet: the first key lands on the first row instead of acting from an unseen one.
    if (index < 0 && ['ArrowDown', 'ArrowUp', 'j', 'k', 'Home', 'End', 'ArrowRight', 'ArrowLeft', 'Enter', ' '].includes(event.key)) {
      focusRow(0);
      event.preventDefault();
      return;
    }
    const i = index;
    const row = rows[i];
    if (event.key === 'ArrowDown' || event.key === 'j') focusRow(i + 1);
    else if (event.key === 'ArrowUp' || event.key === 'k') focusRow(i - 1);
    else if (event.key === 'Home') focusRow(0);
    else if (event.key === 'End') focusRow(rows.length - 1);
    else if (event.key === 'ArrowRight') {
      if (row.expandable && !row.expanded) setExpanded(row.process.uid, true);
      else if (row.expanded) focusRow(i + 1);
    } else if (event.key === 'ArrowLeft') {
      if (row.expanded) setExpanded(row.process.uid, false);
      else if (row.process.parent) focusRow(rows.findIndex((r) => r.process === row.process.parent));
    } else if (event.key === ' ') {
      if (row.expandable) setExpanded(row.process.uid, !row.expanded);
    } else if (event.key === 'Enter') choose(row);
    else return;
    event.preventDefault();
  }

  function onfocus(event: FocusEvent): void {
    if (event.target === list && active === null && rows.length) active = rows[0].process.uid;
  }

  function eventsOf(process: Process): void {
    if (!guidField || !process.guid) return;
    view.q = fieldTerm(guidField.name, process.guid);
    view.t = null;
    view.d = false;
    view.route = 'explore';
  }

  function activityOf(process: Process, key: keyof Activity): void {
    const terms = process.guid && process.rawGuid ? activityTerms(schema, process.rawGuid, key) : null;
    if (!terms) return;
    view.q = terms;
    view.t = null;
    view.d = false;
    view.route = 'explore';
  }

  // A root's parent is not in the tree: never started in these logs, named by a guid no start carries, past the ancestor depth or count, or cut out of a cycle.
  const startedBy = (p: Process) => basename(p.parentImage) || (p.ppid === null ? '' : `PID ${p.ppid}`);
  const matched = (p: Process) => `${p.lvl === null ? '' : `${levelLabel(p.lvl)}, `}${formatCount(p.hits)} ${p.hits === 1 ? 'rule' : 'rules'} matched`;
  const subtreeTitle = (p: Process) =>
    `${formatCount(p.descendants)} ${p.descendants === 1 ? 'descendant' : 'descendants'}` +
    (p.subtreeHits > 0 ? `, ${formatCount(p.subtreeHits)} descendant ${p.subtreeHits === 1 ? 'hit' : 'hits'} (max ${levelLabel(p.subtreeMaxLvl)})` : '');
  const indentPx = (depth: number) => Math.min(depth, MAX_INDENT_DEPTH) * 16;
</script>

<main class="processes">
  <header>
    <h1 tabindex="-1">Processes</h1>
    {#if tree.slot.data && !tree.slot.pending}
      <output>{formatCount(tree.slot.data.starts)} process {tree.slot.data.starts === 1 ? 'start' : 'starts'}{filtered ? ' under the current filters' : ''}</output>
    {:else if tree.slot.stopped}
      <output>Stopped</output>
    {:else if findable && !tree.slot.failure}
      <output>{tree.slot.data ? 'Counting process starts' : 'Reading the process starts'}</output>
    {/if}
    <span class="actions">
      <input
        type="search"
        class="tree-filter"
        aria-label="Filter process tree"
        placeholder="Filter image, command line, PID, user, host…"
        bind:value={treeFilter}
        spellcheck="false"
        autocomplete="off"
        onkeydown={(e) => { if (e.key === 'Escape' && treeFilter) { e.stopPropagation(); treeFilter = ''; } }}
      />
      {#if filterInfo}
        <span class="match-count">{formatCount(filterInfo.matches)} {filterInfo.matches === 1 ? 'match' : 'matches'}</span>
      {/if}
      <button type="button" disabled={!tree.slot.data} onclick={() => applyExpanded(new Set(withChildren(tree.slot.data?.roots ?? [])))}>Expand all</button>
      <button type="button" disabled={!tree.slot.data} onclick={() => applyExpanded(new Set())}>Collapse all</button>
      <button type="button" disabled={!tree.slot.data || !hasDetectedBranches} onclick={expandDetected}>Expand detected branches</button>
      <button type="button" disabled={detectedNodes.length === 0} onclick={jumpNextDetection}>Next detection</button>
      {#if tree.slot.stopped}<button type="button" onclick={runAgain}>Run again</button>{/if}
    </span>
  </header>

  <div class="sub-bar" role="toolbar" aria-label="Selected process actions">
    {#if current?.guid && guidField}
      <span class="sel-label" title={current.image ?? ''}>{basename(current.image) || 'unknown image'}{current.pid ? ` (${current.pid})` : ''}</span>
      <button type="button" onclick={() => current && eventsOf(current)}>Events of this process</button>
      {#if current.activity}
        {#each ACTIVITY as kind (kind.key)}
          {#if current.activity[kind.key] > 0}
            <button type="button" onclick={() => current && activityOf(current, kind.key)}
              title={`Open this process's ${kind.label.toLowerCase()} events in Explore`}>{kind.label} {formatCount(current.activity[kind.key])}</button>
          {/if}
        {/each}
      {/if}
    {:else if current}
      <span class="sel-hint">{basename(current.image) || 'unknown image'} has no ProcessGuid for activity pivot.</span>
    {:else}
      <span class="sel-hint">Select a process to open its events or Sysmon activity in Explore.</span>
    {/if}
  </div>

  {#if !findable}
    <p class="note">This package has no Channel and EventID fields, so process starts cannot be told apart.</p>
  {:else if tree.slot.failure}
    <p class="note failure" role="alert">The processes could not be read: {tree.slot.failure}. Change the search, or reload the page if this repeats.</p>
  {:else if tree.slot.stopped}
    <p class="note" role="status">Stopped.</p>
  {:else}
    <!-- One grid row for every note, so the tree keeps the rest of the height however many there are. -->
    <div class="notes">
      {#if tree.slot.data && tree.slot.data.starts > tree.slot.data.shown}
        <p class="note">The filters keep {formatCount(tree.slot.data.starts)} process starts; the tree shows the first {formatCount(PROCESS_LIMIT)} by start time. Narrow the search or the time range to see the rest.</p>
      {/if}
      {#if tree.slot.data?.capped}
        <p class="note">Ancestors stop at {formatCount(ANCESTOR_LIMIT)}; the nearest are shown. Narrow the search to see the rest.</p>
      {/if}
      {#if tree.slot.data?.cut && !tree.slot.data.capped}
        <p class="note">{formatCount(tree.slot.data.cut)} {tree.slot.data.cut === 1 ? 'chain stops' : 'chains stop'} after {ANCESTOR_DEPTH} generations of ancestors: the oldest start shown has an earlier parent in the package that the tree does not reach.</p>
      {/if}
      {#if tree.slot.data?.context}<p class="note">Italic rows are ancestors outside the filters. A start links to the start its parent ProcessGuid names, or, when it names none, to the latest earlier start of its parent PID on the same host.</p>{/if}
      {#if !guidField}<p class="note">This package has no ProcessGuid field, so processes link by host, parent PID and start time.</p>{/if}
      {#if tree.slot.data && !tree.slot.pending && rows.length === 0}<p class="note">{filterInfo ? 'No process matches the tree filter.' : 'No process starts (Sysmon event 1 or Security event 4688) match the filters.'}</p>{/if}
    </div>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div id="process-tree" class="tree" role="tree" aria-label="Process starts" tabindex="0"
      aria-activedescendant={active === null ? undefined : `proc-${active}`}
      data-starts={tree.slot.pending || !tree.slot.data ? '' : tree.slot.data.starts}
      data-shown={tree.slot.pending || !tree.slot.data ? '' : tree.slot.data.shown}
      class:stale={tree.slot.pending && tree.slot.data !== null} aria-busy={tree.slot.pending}
      bind:this={list} bind:clientHeight={height} onscroll={(e) => (scrollTop = e.currentTarget.scrollTop)} {onkeydown} {onfocus}>
      <div class="head" aria-hidden="true">
        <span>Process</span><span class="pid">PID</span><span class="user">User</span><span class="host">Host</span><span class="time">Started (UTC)</span><span>Detections</span><span class="act">Activity</span>
      </div>
      {#if tree.slot.pending && !tree.slot.data}<div class="waiting"><Placeholder label="Reading the process starts" lines={8} /></div>{/if}
      <div class="spacer" style:height={`${rows.length * ROW}px`}>
        {#each shown as { row, at } (row.process.uid)}
          {@const indent = indentPx(row.depth)}
          <!-- svelte-ignore a11y_click_events_have_key_events -->
          <div id={`proc-${row.process.uid}`} data-uid={row.process.uid} role="treeitem" aria-level={row.depth + 1}
            aria-setsize={row.setsize} aria-posinset={row.posinset} aria-expanded={row.expandable ? row.expanded : undefined}
            aria-selected={row.process.uid === active} tabindex="-1" class="row" class:context={row.process.context} class:active={row.process.uid === active}
            style:top={`${at * ROW}px`} onclick={() => choose(row)}>
            <span class="name" style:padding-left={`${indent}px`}>
              {#if indent > 0}<span class="guides" aria-hidden="true" style:width={`${indent}px`}></span>{/if}
              <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
              <span class="chev" aria-hidden="true" onclick={(e) => { e.stopPropagation(); active = row.process.uid; list?.focus(); if (row.expandable) setExpanded(row.process.uid, !row.expanded); }}>{row.expandable ? (row.expanded ? '▾' : '▸') : ''}</span>
              {#if row.depth > MAX_INDENT_DEPTH}<span class="depth-pill" title={`Nesting depth ${row.depth}`}>L{row.depth}</span>{/if}
              <span class="image" title={row.process.image ?? undefined}>{basename(row.process.image) || 'unknown image'}</span>
              {#if row.expandable && !row.expanded && row.process.descendants > 0}
                <span class="rollup" title={subtreeTitle(row.process)}>
                  +{formatCount(row.process.descendants)}{#if row.process.subtreeHits > 0}<i class="sub-dot" style:background={levelInk(row.process.subtreeMaxLvl)}></i>{/if}
                </span>
              {/if}
              {#if row.depth === 0 && startedBy(row.process)}<span class="by">started by {startedBy(row.process)}</span>{/if}
              {#if row.process.commandLine}<span class="cmd" title={row.process.commandLine}>{row.process.commandLine}</span>{/if}
            </span>
            <span class="pid">{row.process.pid ?? ''}</span>
            <span class="user" title={row.process.user ?? undefined}>{row.process.user ?? ''}</span>
            <span class="host" title={row.process.host ?? undefined}>{row.process.host ?? ''}</span>
            <span class="time">{row.process.t === null ? 'No time' : isoTime(row.process.t, false)}</span>
            <span class="badge" title={row.process.lvl === null ? undefined : matched(row.process)}>
              {#if row.process.lvl !== null}
                <i style:background={levelInk(row.process.lvl)}></i><span aria-hidden="true">{levelLabel(row.process.lvl)}, {formatCount(row.process.hits)}</span>
                <span class="sr">{matched(row.process)}</span>
              {/if}
            </span>
            <span class="act" title="Network connections, DNS queries, files created and registry changes Sysmon records for this process">{activitySummary(row.process.activity)}</span>
          </div>
        {/each}
      </div>
    </div>
  {/if}
</main>

<style>
  .processes { display: grid; grid-template-rows: auto auto auto minmax(0, 1fr); min-height: 0; padding: 16px 24px 0; background: var(--paper); min-width: 0; }
  header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px 16px; }
  h1 { margin: 0; font-size: var(--t-18); }
  output { font-weight: 600; }
  .actions { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; }
  .tree-filter { min-height: 28px; width: 260px; max-width: 100%; box-sizing: border-box; padding: 3px 8px; background: var(--paper); color: var(--ink); border: 1px solid var(--rule); border-radius: var(--radius); font-size: var(--t-13); }
  .match-count { font-size: var(--t-12); color: var(--ink-2); font-variant-numeric: tabular-nums; }
  .actions button, .sub-bar button { min-height: 28px; padding: 3px 10px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); cursor: pointer; color: var(--ink); font-size: var(--t-13); }
  .actions button:hover:not(:disabled), .sub-bar button:hover:not(:disabled) { border-color: var(--signal); }
  .actions button:disabled { opacity: 0.5; cursor: default; }
  .sub-bar { display: flex; align-items: center; gap: 8px; min-height: 36px; margin-top: 8px; padding: 4px 10px; background: var(--panel); border: 1px solid var(--rule); border-radius: var(--radius); overflow-x: auto; white-space: nowrap; }
  .sel-label { font: 600 var(--t-13) / 1 var(--mono); color: var(--ink); }
  .sel-hint { color: var(--ink-2); font-size: var(--t-13); }
  .note { margin: 6px 0; color: var(--ink-2); font-size: var(--t-13); }
  .failure { color: var(--danger); }
  .tree { position: relative; overflow: auto; min-height: 240px; border-top: 1px solid var(--rule); margin-top: 8px; }
  .tree:focus-visible { outline: 2px solid var(--signal); outline-offset: -2px; }
  .head { position: sticky; top: 0; z-index: 1; height: 28px; min-width: 1060px; box-sizing: border-box; display: grid; grid-template-columns: minmax(0, 1fr) 64px 160px 160px 190px 120px 160px; gap: 8px; align-items: center; padding: 0 8px; background: var(--panel); border-bottom: 1px solid var(--rule); color: var(--ink-2); font-size: var(--t-12); font-weight: 600; }
  .head .pid { text-align: right; }
  .spacer { position: relative; min-width: 1060px; }
  .waiting { padding: 4px 8px; max-width: 720px; }
  .row { position: absolute; left: 0; right: 0; height: 28px; display: grid; grid-template-columns: minmax(0, 1fr) 64px 160px 160px 190px 120px 160px; gap: 8px; align-items: center; padding: 0 8px; border-bottom: 1px solid color-mix(in srgb, var(--rule) 50%, transparent); cursor: pointer; font-size: var(--t-13); }
  .row:hover { background: color-mix(in srgb, var(--signal) 6%, transparent); }
  .row.active { background: color-mix(in srgb, var(--signal) 14%, transparent); }
  .row.context { opacity: 0.78; font-style: italic; }
  .name { position: relative; display: flex; align-items: center; gap: 6px; min-width: 0; white-space: nowrap; overflow: hidden; }
  .guides { position: absolute; left: 0; top: 0; bottom: 0; pointer-events: none; background-image: repeating-linear-gradient(to right, transparent 0, transparent 11px, color-mix(in srgb, var(--rule) 75%, transparent) 11px, color-mix(in srgb, var(--rule) 75%, transparent) 12px, transparent 12px, transparent 16px); }
  .chev { flex: none; display: inline-grid; place-items: center; width: 24px; height: 24px; color: var(--ink-2); cursor: pointer; }
  .depth-pill { flex: none; padding: 0 4px; border: 1px solid var(--rule); border-radius: var(--radius); font: 400 11px / 1.4 var(--mono); color: var(--ink-2); }
  .rollup { flex: none; display: inline-flex; align-items: center; gap: 4px; padding: 0 5px; border-radius: var(--radius); background: var(--panel); border: 1px solid color-mix(in srgb, var(--rule) 80%, transparent); font: 400 11px / 1.4 var(--mono); color: var(--ink-2); }
  .sub-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
  .image { font-family: var(--mono); }
  .by { flex: none; color: var(--ink-2); font-size: var(--t-12); }
  .cmd { font: 400 var(--t-12) / 1 var(--mono); color: var(--ink-2); overflow: hidden; text-overflow: ellipsis; }
  .pid { font-variant-numeric: tabular-nums; text-align: right; }
  .user, .host { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .time { font-family: var(--mono); white-space: nowrap; }
  .act { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font: 400 var(--t-12) / 1 var(--mono); color: var(--ink-2); }
  .badge { display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
  .badge i { width: 8px; height: 8px; border-radius: 1px; display: inline-block; }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  .stale { opacity: 0.5; }
  @media (max-width: 720px) {
    .processes { padding: 12px 12px 0; }
    .spacer, .head { min-width: 0; }
    .head { grid-template-columns: minmax(0, 1fr) 56px 96px; }
    .row { grid-template-columns: minmax(0, 1fr) 56px 96px; }
    .user, .host, .time, .act { display: none; }
  }
</style>
