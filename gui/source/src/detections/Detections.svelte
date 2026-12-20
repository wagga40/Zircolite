<script lang="ts">
  import { tacticName } from '../attack/catalog';
  import type { Db } from '../engine/db';
  import type { Manifest } from '../engine/manifest';
  import { levelInk } from '../engine/levels';
  import { isSuperseded } from '../engine/queries';
  import type { Schema } from '../engine/schema';
  import { csvLine } from '../explore/export';
  import type { QueryState } from '../state/query.svelte';
  import { run, runAgain } from '../state/run.svelte';
  import { detectionsState, type DetectionsSort } from '../state/views.svelte';
  import { download } from '../ui/download';
  import { formatCount } from '../ui/format';
  import Placeholder from '../ui/Placeholder.svelte';
  import { ownScope } from '../ui/scope';
  import RuleItem from './RuleItem.svelte';
  import {
    type DetectionCountRow, detectionCountsSql, levelLabel, mergeDetectionCounts, type RuleGroup, type RuleMeta,
    RULES_METADATA_SQL, type SectionRow, sections,
  } from './rules';

  let { db: page, schema, manifest, query }: { db: Db; schema: Schema; manifest: Manifest; query: QueryState } = $props();
  // The view's scope lives as long as the view, on the page's one Db.
  // svelte-ignore state_referenced_locally
  const db = ownScope(page, 'detections');

  interface Loaded {
    groups: RuleGroup[];
    sectionRows: SectionRow[];
    events: number;
  }

  let loaded = $state.raw<Loaded | null>(null);
  let pending = $state(true);
  let failure = $state<string | null>(null);
  // A stop leaves no answer: the counts on screen would belong to an earlier filter.
  let stopped = $state(false);
  let ticket = 0;

  $effect(() => {
    void run.generation;
    const where = query.where;
    const mine = ++ticket;
    pending = true;
    failure = null;
    stopped = false;
    void (async () => {
      try {
        const meta = await db.rows<RuleMeta>(RULES_METADATA_SQL, { lane: 'counts' });
        const counts = await db.rows<DetectionCountRow>(detectionCountsSql(where), { lane: 'counts' });
        if (mine !== ticket) return;
        loaded = mergeDetectionCounts(meta, counts);
        pending = false;
      } catch (error) {
        if (mine !== ticket) return;
        pending = false;
        // The counts on screen would belong to an earlier filter.
        if (!isSuperseded(error)) {
          loaded = null;
          failure = error instanceof Error ? error.message : String(error);
        } else if (run.stopped) {
          loaded = null;
          stopped = true;
        }
      }
    })();
  });

  function matchesLocal(group: RuleGroup, needle: string): boolean {
    if (!needle) return true;
    const haystack = [
      group.title,
      group.key,
      ...group.variants.map((v) => v.id),
      ...group.tactics,
      ...group.tactics.map(tacticName),
      ...group.techniques,
    ].join('\n').toLowerCase();
    return haystack.includes(needle);
  }

  const baseGroups = $derived.by(() => {
    if (!loaded) return [];
    const needle = detectionsState.localSearch.trim().toLowerCase();
    return loaded.groups.filter((g) => {
      if (!detectionsState.showEmpty && g.events === 0) return false;
      if (detectionsState.correlationsOnly && !g.correlation) return false;
      return matchesLocal(g, needle);
    });
  });

  const severityCounts = $derived.by(() => {
    const counts = new Map<number, number>();
    for (const g of baseGroups) counts.set(g.rank, (counts.get(g.rank) ?? 0) + 1);
    if (detectionsState.levelFilter) {
      const target = Number(detectionsState.levelFilter);
      if (!Number.isNaN(target) && !counts.has(target)) counts.set(target, 0);
    }
    return [...counts.entries()].sort((a, b) => b[0] - a[0]).map(([rank, rules]) => ({ rank, rules }));
  });

  const filteredGroups = $derived.by(() => {
    if (!detectionsState.levelFilter) return baseGroups;
    const target = Number(detectionsState.levelFilter);
    return Number.isNaN(target) ? baseGroups : baseGroups.filter((g) => g.rank === target);
  });

  const shown = $derived(loaded && detectionsState.sortBy === 'level' ? sections(filteredGroups, loaded.sectionRows, true) : []);
  const flat = $derived.by(() => {
    if (detectionsState.sortBy === 'level') return [];
    const copy = [...filteredGroups];
    if (detectionsState.sortBy === 'title') {
      return copy.sort((a, b) => a.title.localeCompare(b.title, 'en') || b.events - a.events);
    }
    return copy.sort((a, b) => b.events - a.events || b.rank - a.rank || a.title.localeCompare(b.title, 'en'));
  });
  const displayedRules = $derived(detectionsState.sortBy === 'level' ? shown.flatMap((s) => s.rules) : flat);

  const matchedRules = $derived(loaded ? loaded.groups.filter((g) => g.events > 0).length : 0);
  const hidden = $derived(loaded ? loaded.groups.length - matchedRules : 0);
  const filtered = $derived(query.where !== 'TRUE');
  const localFiltered = $derived(
    detectionsState.localSearch.trim() !== '' || detectionsState.levelFilter !== '' || detectionsState.correlationsOnly,
  );
  const SORTS: { id: DetectionsSort; label: string }[] = [
    { id: 'level', label: 'By severity' },
    { id: 'events', label: 'By matches' },
    { id: 'title', label: 'By title' },
  ];

  function toggle(key: string): void {
    detectionsState.expanded = detectionsState.expanded.includes(key)
      ? detectionsState.expanded.filter((k) => k !== key)
      : [...detectionsState.expanded, key];
  }

  function toggleLevel(rank: number): void {
    const value = String(rank);
    detectionsState.levelFilter = detectionsState.levelFilter === value ? '' : value;
  }

  function expandAll(): void {
    const next = new Set(detectionsState.expanded);
    for (const group of displayedRules) next.add(group.key);
    detectionsState.expanded = [...next];
  }

  function collapseAll(): void {
    detectionsState.expanded = [];
  }

  function exportCsv(): void {
    if (!displayedRules.length) return;
    const head = csvLine(['Level', 'Title', 'Rule ID', 'Rule key', 'Correlation', 'Tactics', 'Techniques', 'Variants', 'Events']);
    const body = displayedRules.map((g) => csvLine(
      [
        levelLabel(g.rank),
        g.title,
        g.variants[0]?.id ?? '',
        g.key,
        g.correlation ? 'yes' : 'no',
        g.tactics.map(tacticName).join('; '),
        g.techniques.join('; '),
        String(g.variants.length),
        String(g.events),
      ],
      [false, false, false, false, false, false, false, true, true],
    ));
    download('zircolite-detections.csv', ['\uFEFF', head, ...body], 'text/csv;charset=utf-8');
  }
</script>

<main class="detections" aria-busy={pending}>
  <header class="bar">
    <div class="bar-top">
      <h1 tabindex="-1">Detections</h1>
      <output id="detections-summary" data-rules={pending ? '' : matchedRules} data-events={pending ? '' : (loaded?.events ?? '')}>
        {#if stopped}Stopped{:else if loaded}{formatCount(matchedRules)} {matchedRules === 1 ? 'rule' : 'rules'} matched {formatCount(loaded.events)} {loaded.events === 1 ? 'event' : 'events'}{filtered ? ' under the current filters' : ''}{:else}Counting detections{/if}
      </output>
      {#if hidden}
        <button type="button" aria-pressed={detectionsState.showEmpty} onclick={() => (detectionsState.showEmpty = !detectionsState.showEmpty)}>{detectionsState.showEmpty ? 'Hide' : 'Show'} {formatCount(hidden)} {hidden === 1 ? 'rule' : 'rules'} without events here</button>
      {/if}
    </div>
    <div class="toolbar">
      <input
        type="search"
        class="filter-input"
        aria-label="Filter rules"
        placeholder="Filter rules by title, ID, tactic, technique…"
        bind:value={detectionsState.localSearch}
        spellcheck="false"
        autocomplete="off"
      />
      {#if severityCounts.length > 0}
        <div class="levels" role="group" aria-label="Filter by severity">
          {#each severityCounts as item (item.rank)}
            <button
              type="button"
              class="pill"
              aria-pressed={detectionsState.levelFilter === String(item.rank)}
              onclick={() => toggleLevel(item.rank)}
            >
              <i style:background={levelInk(item.rank)}></i>{levelLabel(item.rank)} <span class="cnt">{formatCount(item.rules)}</span>
            </button>
          {/each}
        </div>
      {/if}
      {#if manifest.totals.alerts > 0}
        <button type="button" aria-pressed={detectionsState.correlationsOnly} onclick={() => (detectionsState.correlationsOnly = !detectionsState.correlationsOnly)}>Correlations only</button>
      {/if}
      <div class="sorts" role="group" aria-label="Sort rules">
        {#each SORTS as item (item.id)}
          <button type="button" aria-pressed={detectionsState.sortBy === item.id} onclick={() => (detectionsState.sortBy = item.id)}>{item.label}</button>
        {/each}
      </div>
      <div class="bulk">
        <button type="button" disabled={displayedRules.length === 0} onclick={expandAll}>Expand all</button>
        <button type="button" disabled={detectionsState.expanded.length === 0} onclick={collapseAll}>Collapse all</button>
        <button type="button" disabled={displayedRules.length === 0} onclick={exportCsv}>Export CSV</button>
      </div>
    </div>
  </header>
  {#if loaded && displayedRules.length > 0}
    <p class="note">
      {#if detectionsState.sortBy === 'level'}An event matched by rules at several levels counts once in each level section, and once in the total above.{:else}Showing {formatCount(displayedRules.length)} {displayedRules.length === 1 ? 'rule' : 'rules'} sorted {detectionsState.sortBy === 'title' ? 'by title' : 'by matches'}.{/if}
    </p>
  {/if}
  {#if failure}
    <p class="note failure" role="alert">The detections could not be counted: {failure}. Change the search, or reload the page if this repeats.</p>
  {:else if stopped}
    <p class="note" role="status">Stopped. <button type="button" class="again" onclick={runAgain}>Run again</button></p>
  {:else if loaded && displayedRules.length === 0}
    <p class="note">
      {#if manifest.totals.rules_matched === 0}No rule matched any event in this run.{:else if localFiltered}No rule matches the current local rule filters. <button type="button" class="again" onclick={() => { detectionsState.localSearch = ''; detectionsState.levelFilter = ''; detectionsState.correlationsOnly = false; }}>Clear rule filters</button>{:else}No detection matches the current filters. Remove a filter to see them.{/if}
    </p>
  {/if}
  {#if pending && !loaded && !failure && !stopped}<div class="waiting"><Placeholder label="Counting the detections of each rule" lines={6} /></div>{/if}
  <div class="list" class:stale={pending && loaded !== null}>
    {#if detectionsState.sortBy === 'level'}
      {#each shown as section (section.rank)}
        <section aria-label={levelLabel(section.rank)}>
          <h2><i style:background={levelInk(section.rank)}></i>{levelLabel(section.rank)}: {formatCount(section.rules.length)} {section.rules.length === 1 ? 'rule' : 'rules'}{#if !localFiltered}, {formatCount(section.events)} {section.events === 1 ? 'event' : 'events'}{/if}</h2>
          <ul>
            {#each section.rules as group (group.key)}
              <RuleItem {db} {schema} {group} expanded={detectionsState.expanded.includes(group.key)} ontoggle={() => toggle(group.key)} />
            {/each}
          </ul>
        </section>
      {/each}
    {:else if flat.length > 0}
      <section aria-label="Matched rules">
        <ul>
          {#each flat as group (group.key)}
            <RuleItem {db} {schema} {group} expanded={detectionsState.expanded.includes(group.key)} ontoggle={() => toggle(group.key)} />
          {/each}
        </ul>
      </section>
    {/if}
  </div>
</main>

<style>
  .waiting { padding: 8px 16px; max-width: 720px; }
  .detections { min-height: 0; overflow: auto; background: var(--paper); }
  .bar { position: sticky; top: 0; z-index: 2; display: grid; gap: 8px; padding: 12px 16px; background: var(--panel); border-bottom: 1px solid var(--rule); }
  .bar-top { display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px 16px; }
  .toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; }
  .filter-input { flex: 1 1 220px; max-width: 340px; min-height: 28px; box-sizing: border-box; padding: 3px 8px; background: var(--paper); color: var(--ink); border: 1px solid var(--rule); border-radius: var(--radius); font-size: var(--t-13); }
  .levels, .sorts, .bulk { display: inline-flex; flex-wrap: wrap; gap: 4px; }
  h1 { margin: 0; font-size: var(--t-18); }
  output { font-weight: 600; }
  .bar button, .again { min-height: 28px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 3px 10px; cursor: pointer; font-size: var(--t-13); color: var(--ink); }
  .bar button:hover:not(:disabled), .again:hover { border-color: var(--signal); }
  .bar button:disabled { opacity: 0.5; cursor: default; }
  .bar button[aria-pressed='true'] { border-color: var(--signal); color: var(--signal); font-weight: 600; }
  .pill { display: inline-flex; align-items: center; gap: 5px; }
  .pill i { width: 8px; height: 8px; border-radius: 1px; flex: none; }
  .cnt { color: var(--ink-2); font-size: var(--t-12); font-variant-numeric: tabular-nums; }
  h2 { display: flex; align-items: center; gap: 8px; margin: 0; padding: 16px 16px 6px; font-size: var(--t-15); }
  h2 i { width: 10px; height: 10px; border-radius: 1px; }
  ul { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--rule); }
  .note { margin: 12px 16px; color: var(--ink-2); }
  .failure { color: var(--danger); }
  .stale { opacity: 0.5; transition: opacity var(--motion); }
</style>
