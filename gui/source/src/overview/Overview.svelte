<script lang="ts">
  import { heatInk } from '../attack/attack';
  import type { Db } from '../engine/db';
  import { levelInk } from '../engine/levels';
  import { hasExploreTable, type Manifest } from '../engine/manifest';
  import type { Field, Schema } from '../engine/schema';
  import Strip from '../explore/Strip.svelte';
  import { topValuesSql } from '../explore/sidebar';
  import { indexCovers } from '../explore/table';
  import { appendRaw, appendTerm, quoteValue } from '../search/edit';
  import type { QueryState } from '../state/query.svelte';
  import { run, runAgain } from '../state/run.svelte';
  import { view } from '../state/view.svelte';
  import { setEntityKind } from '../state/views.svelte';
  import { formatCount } from '../ui/format';
  import { Panel, type Slot } from '../ui/panel.svelte';
  import Placeholder from '../ui/Placeholder.svelte';
  import { ownScope } from '../ui/scope';
  import {
    entityField, type OverviewPanelRow, overviewPanelsSql, splitOverviewPanels, type TacticCell, tacticCells,
    type Tile, tiles, type TopRule,
  } from './overview';

  let { db: page, schema, manifest, query }: { db: Db; schema: Schema; manifest: Manifest; query: QueryState } = $props();
  // The view's scope lives as long as the view, on the page's one Db.
  // svelte-ignore state_referenced_locally
  const db = ownScope(page, 'overview');

  interface TopValue { v: string; n: number; total: number }
  const host = $derived(entityField('host', schema));
  const user = $derived(entityField('user', schema));
  const panelSet = new Panel<{ tiles: Tile[]; total: number; tactics: TacticCell[]; rules: TopRule[] }>();
  const hostPanel = new Panel<TopValue[]>();
  const userPanel = new Panel<TopValue[]>();
  const panelsSlot = $derived(panelSet.slot);
  const hostSlot = $derived(hostPanel.slot);
  const userSlot = $derived(userPanel.slot);
  const fromExplore = $derived(hasExploreTable(manifest) && indexCovers(query.compiled.tree, query.onIndex));

  $effect(() => {
    void run.generation;
    const where = query.where;
    const hostField = host;
    const userField = user;
    const tactics = manifest.tactics;
    panelSet.load(async () => {
      const split = splitOverviewPanels(await db.rows<OverviewPanelRow>(overviewPanelsSql(where), { lane: 'overview' }));
      return {
        tiles: tiles(split.eventRows, split.ruleRows),
        total: split.total,
        tactics: tacticCells(tactics, split.tacticRows),
        rules: split.topRules,
      };
    });
    const top = (field: Field | undefined, kind: string): Promise<TopValue[]> =>
      field ? db.rows<TopValue>(topValuesSql(field, where, 8), { lane: `top-${kind}` }) : Promise.resolve([]);
    hostPanel.load(() => top(hostField, 'host'));
    userPanel.load(() => top(userField, 'user'));
  });

  const tileTotal = $derived(panelsSlot.data ? panelsSlot.data.total : null);
  const detectedPct = $derived.by(() => {
    if (tileTotal === null || manifest.totals.events <= 0) return null;
    const pct = (tileTotal / manifest.totals.events) * 100;
    return pct > 0 && pct < 0.1 ? '<0.1' : pct.toFixed(1);
  });
  const maxRuleEvents = $derived(Math.max(1, ...(panelsSlot.data?.rules.map((r) => r.events) ?? [0])));
  const anyStopped = $derived([panelsSlot, hostSlot, userSlot].some((slot) => slot.stopped));
  const filtered = $derived(query.where !== 'TRUE');
  const busy = $derived([panelsSlot, hostSlot, userSlot].some((slot) => slot.pending));

  function explore(term: string): void {
    view.q = appendRaw(view.q, term);
    view.route = 'explore';
  }

  function exploreValue(field: Field, value: string): void {
    view.q = appendTerm(view.q, field.name, value, false);
    view.route = 'explore';
  }

  const lists = $derived([
    { label: 'Top hosts', entityKind: 'hosts' as const, field: host, slot: hostSlot, max: Math.max(1, ...(hostSlot.data?.map((r) => r.n) ?? [0])) },
    { label: 'Top users', entityKind: 'users' as const, field: user, slot: userSlot, max: Math.max(1, ...(userSlot.data?.map((r) => r.n) ?? [0])) },
  ]);
</script>

{#snippet problem(slot: Slot<unknown>, what: string)}
  {#if slot.failure}
    <p class="note failure" role="alert">The {what} could not be counted: {slot.failure}. Change the search, or reload the page if this repeats.</p>
  {:else if slot.stopped}
    <p class="note" role="status">Stopped.</p>
  {/if}
{/snippet}

<main class="overview" aria-busy={busy}>
  <div class="page">
    <header>
      <h1 tabindex="-1">Overview</h1>
      <output id="overview-summary" class:stale={panelsSlot.pending} aria-busy={panelsSlot.pending}>
        {#if tileTotal !== null && !panelsSlot.pending}
          {#if detectedPct !== null && !filtered}
            {formatCount(tileTotal)} of {formatCount(manifest.totals.events)} events ({detectedPct}%) with detections
          {:else}
            {formatCount(tileTotal)} {tileTotal === 1 ? 'event' : 'events'} with detections{detectedPct === null ? '' : ` (${detectedPct}% of package)`}{filtered ? ' under the current filters' : ''}
          {/if}
        {:else if panelsSlot.stopped}Stopped{:else}Counting detections{/if}
      </output>
      {#if anyStopped}<button type="button" class="again" onclick={runAgain}>Run again</button>{/if}
    </header>

    <section id="overview-tiles" class="tiles" class:stale={panelsSlot.pending && panelsSlot.data !== null} aria-label="Events by highest detection level" data-events={panelsSlot.pending ? '' : (tileTotal ?? '')}>
      {#each panelsSlot.data?.tiles ?? [] as tile (tile.rank)}
        <button type="button" class="tile" class:none={tile.events === 0} disabled={tile.events === 0} data-rank={tile.rank} data-events={tile.events}
          title={tile.events === 0 ? 'No matching events' : tile.rank < 0 ? 'Events detected only by rules whose level is none of Sigma\'s' : `Events whose highest detection is ${tile.level}`}
          onclick={() => explore(tile.term)}>
          <span class="name"><i style:background={levelInk(tile.rank)}></i>{tile.label}</span>
          <span class="count">{formatCount(tile.events)}</span>
          <span class="unit">{tile.events === 1 ? 'event' : 'events'}</span>
          <span class="rules">{formatCount(tile.rules)} {tile.rules === 1 ? 'rule' : 'rules'}</span>
        </button>
      {/each}
    </section>
    {#if panelsSlot.pending && !panelsSlot.data}<Placeholder label="Counting the events of each level" lines={1} />{/if}
    {@render problem(panelsSlot, 'severity counts')}

    <Strip {db} {manifest} where={query.whereWithoutTime} {fromExplore} />

    <section class="tactics" aria-label="Events by ATT&CK tactic">
      <div class="sec-head">
        <h2>ATT&amp;CK tactics{filtered ? ', under the current filters' : ''}</h2>
        <button type="button" class="sec-link" onclick={() => (view.route = 'attack')}>ATT&amp;CK matrix →</button>
      </div>
      {@render problem(panelsSlot, 'tactics')}
      {#if panelsSlot.pending && !panelsSlot.data}<Placeholder label="Counting the events of each tactic" lines={2} />{/if}
      <div class="cells" class:stale={panelsSlot.pending && panelsSlot.data !== null}>
        {#each panelsSlot.data?.tactics ?? [] as cell (cell.tactic)}
          <button type="button" class="cell" class:none={cell.events === 0} data-tactic={cell.tactic}
            style:background={heatInk(cell.share)}
            onclick={() => explore(`tactic:${cell.tactic}`)}>
            <span class="label">{cell.label}</span>
            <span class="count">{formatCount(cell.events)}</span>
          </button>
        {/each}
      </div>
    </section>

    <div class="columns">
      <section aria-label="Top rules" class:stale={panelsSlot.pending && panelsSlot.data !== null}>
        <div class="sec-head">
          <h2>Top rules{filtered ? ', under the current filters' : ''}</h2>
          <button type="button" class="sec-link" onclick={() => (view.route = 'detections')}>All detections →</button>
        </div>
        {@render problem(panelsSlot, 'rules')}
        {#if panelsSlot.pending && !panelsSlot.data}<Placeholder label="Ranking the rules" lines={5} />{/if}
        {#if panelsSlot.data && panelsSlot.data.rules.length === 0}<p class="note">No detection under the current filters.</p>{/if}
        <ol class="list" id="overview-rules">
          {#each panelsSlot.data?.rules ?? [] as rule (rule.key)}
            <li>
              <button type="button" data-key={rule.key} data-events={rule.events} onclick={() => explore(`rulekey:${quoteValue(rule.key)}`)}>
                <i style:background={levelInk(rule.rank)}></i><span class="text" title={rule.title}>{rule.title}</span><span class="n">{formatCount(rule.events)}</span>
              </button>
              <span class="bar" style:inline-size={`${(rule.events / maxRuleEvents) * 100}%`}></span>
            </li>
          {/each}
        </ol>
      </section>
      <div>
        {#each lists as list (list.label)}
          <section aria-label={list.label} class:stale={list.slot.pending && list.slot.data !== null}>
            <div class="sec-head">
              <h2>{list.label}{#if list.field}<span class="field"> ({list.field.name})</span>{/if}</h2>
              <button type="button" class="sec-link" onclick={() => { setEntityKind(list.entityKind); view.route = 'entities'; }}>All entities →</button>
            </div>
            {#if !list.field}<p class="note">This package has no such field.</p>{/if}
            {@render problem(list.slot, list.label.toLowerCase())}
            {#if list.field && list.slot.pending && !list.slot.data}<Placeholder label={`Ranking the ${list.label.slice(4)}`} lines={5} />{/if}
            {#if list.field && list.slot.data && list.slot.data.length === 0}<p class="note">Nothing under the current filters.</p>{/if}
            <ol class="list">
              {#each list.slot.data ?? [] as row (row.v)}
                <li>
                  <button type="button" onclick={() => list.field && exploreValue(list.field, row.v)}>
                    <span class="text mono" title={row.v === '' ? 'empty text' : row.v}>{row.v === '' ? 'empty text' : row.v}</span><span class="n">{formatCount(row.n)}</span>
                  </button>
                  <span class="bar" style:inline-size={`${(row.n / list.max) * 100}%`}></span>
                </li>
              {/each}
            </ol>
          </section>
        {/each}
      </div>
    </div>

    <section class="warnings" aria-label="Run warnings">
      <h2>Run warnings</h2>
      {#if manifest.warnings.length === 0}
        <p class="note">No warnings for this run.</p>
      {:else}
        <ul>{#each manifest.warnings as warning}<li>{warning}</li>{/each}</ul>
      {/if}
      <p class="note">Event filtering: {manifest.run.event_filter}.</p>
    </section>
  </div>
</main>

<style>
  .overview { min-height: 0; overflow: auto; background: var(--paper); }
  .page { max-width: 1200px; padding: 16px; display: grid; gap: 20px; }
  header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 16px; }
  h1 { margin: 0; font-size: var(--t-18); }
  output { font-weight: 600; }
  .stale { opacity: 0.5; transition: opacity var(--motion); }
  .sec-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 6px 12px; margin-bottom: 8px; }
  h2 { margin: 0; font-size: var(--t-15); }
  .warnings h2 { margin-bottom: 8px; }
  .sec-link { min-height: 24px; padding: 0 2px; background: none; border: 0; color: var(--signal); font-size: var(--t-13); cursor: pointer; }
  .sec-link:hover { text-decoration: underline; }
  .tiles { display: grid; grid-auto-flow: column; grid-auto-columns: minmax(0, 1fr); border: 1px solid var(--rule); background: var(--panel); min-height: 92px; }
  .tile { display: grid; gap: 2px; padding: 12px 14px; text-align: left; background: none; border: 0; border-right: 1px solid var(--rule); cursor: pointer; color: var(--ink); }
  .tile:last-child { border-right: 0; }
  .tile:hover:not(:disabled) { background: color-mix(in srgb, var(--signal) 6%, transparent); }
  .tile.none { opacity: 0.55; color: var(--ink-2); }
  .tile:disabled { cursor: default; }
  .name { display: inline-flex; align-items: center; gap: 6px; font-size: var(--t-13); }
  .name i, .list i { width: 8px; height: 8px; border-radius: 1px; flex: none; }
  .tile .count { font: 600 var(--t-22) / 1.1 var(--sans); font-variant-numeric: tabular-nums; }
  .unit, .rules { font-size: var(--t-13); color: var(--ink-2); }
  .cells { display: grid; grid-template-columns: repeat(auto-fill, minmax(118px, 1fr)); background: var(--panel); border-top: 1px solid var(--rule); border-left: 1px solid var(--rule); min-height: 58px; }
  .cell { display: grid; gap: 2px; min-height: 56px; padding: 8px; text-align: left; border: 0; border-right: 1px solid var(--rule); border-bottom: 1px solid var(--rule); background: var(--panel); cursor: pointer; }
  .cell .label { font-size: var(--t-12); }
  .cell .count { font: 600 var(--t-15) / 1.2 var(--sans); font-variant-numeric: tabular-nums; }
  .cell.none { color: var(--ink-2); }
  .columns { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 24px; }
  .list { list-style: none; margin: 0 0 16px; padding: 0; }
  .list li { position: relative; }
  .list button { display: flex; align-items: center; gap: 8px; width: 100%; min-height: 28px; padding: 2px 4px 4px; text-align: left; background: none; border: 0; border-bottom: 1px solid color-mix(in srgb, var(--rule) 60%, transparent); cursor: pointer; color: var(--ink); }
  .list button:hover { background: color-mix(in srgb, var(--signal) 6%, transparent); }
  .bar { position: absolute; left: 0; bottom: 0; height: 2px; background: var(--strip); opacity: 0.6; pointer-events: none; }
  .text { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .mono { font: 400 var(--t-13) / 1.4 var(--mono); }
  .n { font: 400 var(--t-13) / 1 var(--mono); font-variant-numeric: tabular-nums; }
  .field { margin-left: 6px; font-weight: 400; color: var(--ink-2); font-size: var(--t-13); }
  .warnings ul { margin: 0; padding-left: 18px; }
  .note { margin: 4px 0; color: var(--ink-2); font-size: var(--t-13); }
  .failure { color: var(--danger); }
  .again { min-height: 28px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 3px 10px; cursor: pointer; }
  @media (max-width: 720px) {
    .tiles { grid-auto-flow: row; grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .tile { border-bottom: 1px solid var(--rule); }
    .tile:nth-child(2n) { border-right: 0; }
    .tile:nth-last-child(-n + 2):nth-child(2n + 1), .tile:last-child { border-bottom: 0; }
    .tile:last-child:nth-child(2n + 1) { grid-column: 1 / -1; }
    .columns { grid-template-columns: minmax(0, 1fr); }
  }
</style>
