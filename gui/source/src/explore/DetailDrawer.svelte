<script lang="ts">
  import { onDestroy } from 'svelte';
  import { fly } from 'svelte/transition';
  import type { Db } from '../engine/db';
  import type { Manifest } from '../engine/manifest';
  import { levelInk } from '../engine/levels';
  import { nameResolver } from '../engine/names';
  import { isSuperseded } from '../engine/queries';
  import type { Schema } from '../engine/schema';
  import { appendRaw, appendTerm, quoteValue } from '../search/edit';
  import { run, runAgain } from '../state/run.svelte';
  import { view } from '../state/view.svelte';
  import { copyText } from '../ui/clipboard';
  import { drag } from '../ui/drag';
  import { isoTime } from '../ui/format';
  import Placeholder from '../ui/Placeholder.svelte';
  import { focusFallback } from '../ui/focus';
  import { pageTopLayer } from '../ui/layers';
  import { ui } from '../ui/ui.svelte';
  import { defaultColumns, shownColumns, toggleColumn } from './columns';
  import {
    type Entry, familyFields, groupEntries, type Head, headSql, hostEntry, isCurrent, nearbyRange, type RuleRow, rulesSql, valuesSql,
  } from './detail';
  import { ACTIVITY, type Activity, activitySql, activityTerms } from '../processes/activity';
  import Decoded from './Decoded.svelte';
  import { eventJson } from './export';

  let { db, schema, manifest }: { db: Db; schema: Schema; manifest: Manifest } = $props();

  const LONG_LINES = 12;
  const LONG_CHARS = 1200;
  const MIN_DRAWER_W = 360;

  interface Loaded {
    uid: number;
    head: Head;
    entries: Entry[];
    rules: RuleRow[];
  }

  let loaded = $state.raw<Loaded | null>(null);
  let failure = $state<string | null>(null);
  let stopped = $state(false);
  // Choosing the open event again changes nothing, so a failed read is retried from its own button.
  let attempt = $state(0);
  let raw = $state(false);
  let fieldFilter = $state('');
  let expandedValues = $state<Record<string, boolean>>({});
  let copiedKey = $state<string | null>(null);
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;
  let status = $state('');
  // Stepping with j and k leaves focus in the table, so the new event is announced instead.
  let spoken = $state('');
  let heading = $state<HTMLHeadingElement>();
  let element = $state<HTMLElement>();
  let opener: HTMLElement | null = null;
  // Whether an event was open: only closing one returns focus, not the page loading with none.
  let wasOpen = false;
  let ticket = 0;
  let focused = false;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

  onDestroy(() => clearTimeout(copiedTimer));

  // A drawer closing keeps its content for the slide; only a switch to another event makes it stale.
  // A failed load is not a pending one, so the header stays readable beside its error.
  const stale = $derived(view.uid !== null && failure === null && !stopped && !isCurrent(loaded, view.uid));
  const groups = $derived(loaded ? groupEntries(loaded.entries) : []);
  const shownColKeys = $derived(new Set(shownColumns(view.cols, schema).map((field) => field.key)));
  const filteredGroups = $derived.by(() => {
    const q = fieldFilter.trim().toLowerCase();
    if (!q) return groups;
    return groups.flatMap((group) => {
      const entries = group.entries.filter((entry) => entry.name.toLowerCase().includes(q) || entry.value.toLowerCase().includes(q));
      return entries.length ? [{ ...group, entries }] : [];
    });
  });
  const host = $derived(loaded ? hostEntry(loaded.entries) : null);
  const title = $derived(loaded ? titleOf(loaded) : 'Event');
  // What the event's process did, by its ProcessGuid: asked after the event itself, so it never delays it.
  const guid = $derived(loaded?.entries.find((entry) => entry.field.key === 'processguid')?.value ?? null);
  let activity = $state.raw<{ guid: string; counts: Activity } | null>(null);
  let activityTicket = 0;
  $effect(() => {
    const asked = guid;
    const mine = ++activityTicket;
    activity = null;
    const sql = asked ? activitySql(schema, asked) : null;
    if (!asked || !sql) return;
    db.rows<Activity>(sql, { lane: 'drawer-activity' }).then(
      ([counts]) => {
        if (mine === activityTicket && counts) activity = { guid: asked, counts };
      },
      () => {},
    );
  });

  function openActivity(key: keyof Activity): void {
    if (stale || !activity) return;
    const terms = activityTerms(schema, activity.guid, key);
    if (!terms) return;
    view.q = terms;
    view.t = null;
    view.d = false;
    view.route = 'explore';
  }

  function titleOf(l: Loaded): string {
    return [l.head._zl_channel ?? 'Event', l.head._zl_eventid ?? ''].join(' ').trim();
  }

  async function load(uid: number): Promise<Loaded> {
    const [head] = await db.rows<Head>(headSql(schema, uid), { lane: 'drawer' });
    if (!head) throw new Error('this package holds no event with that id; the link may come from another package');
    const fields = familyFields(manifest, schema, head._zl_channel, head._zl_eventid);
    const [values] = await db.rows<Record<string, string | null>>(valuesSql(fields, uid), { lane: 'drawer' });
    const rules = head._zl_has_rules && manifest.totals.hits > 0
      ? await db.rows<RuleRow>(rulesSql(uid), { lane: 'drawer' })
      : [];
    const name = nameResolver(manifest, head._zl_part, head._zl_spelling);
    const entries = fields.flatMap((field, i) => {
      const value = values?.[`_zl_v${i}`];
      return value === null || value === undefined ? [] : [{ field, name: name(field), value }];
    });
    return { uid, head, entries, rules };
  }

  $effect(() => {
    const uid = view.uid;
    const mine = ++ticket;
    // The drawer is not tied to a view: it stays open across a route switch. A deep link or Back leaves focus on the body, which is no opener.
    if (uid !== null && opener === null && document.activeElement instanceof HTMLElement && document.activeElement !== document.body && !element?.contains(document.activeElement)) {
      opener = document.activeElement;
    }
    // Closing keeps what is shown until the outro ends, so the drawer does not flash empty while it slides away.
    if (uid === null) {
      // Back closes the drawer as well as Escape does; either way focus goes back where it came from.
      if (wasOpen && (document.activeElement === document.body || element?.contains(document.activeElement))) focusFallback(opener)?.focus();
      wasOpen = false;
      opener = null;
      focused = false;
      spoken = '';
      return;
    }
    wasOpen = true;
    // Read only while open: Run again pressed elsewhere must not move focus out of a closed drawer.
    void run.generation;
    void attempt;
    failure = null;
    stopped = false;
    status = '';
    load(uid).then(
      (result) => {
        if (mine !== ticket) return;
        loaded = result;
        expandedValues = {};
        if (focused) spoken = `${titleOf(result)}, ${result.head._zl_t === null ? 'no time' : `${isoTime(result.head._zl_t)} UTC`}`;
      },
      (error: unknown) => {
        if (mine !== ticket) return;
        loaded = null;
        if (!isSuperseded(error)) failure = error instanceof Error ? error.message : String(error);
        else if (run.stopped) stopped = true;
        // A newer event would have moved the ticket on, so nothing else of the drawer's replaced this one.
        else failure = 'the query was interrupted';
      },
    );
  });

  // Move focus into the drawer when it opens, not on every event shown in it.
  $effect(() => {
    if ((loaded || failure || stopped) && heading && !focused) {
      focused = true;
      heading.focus();
    }
  });

  function settle(): void {
    if (view.uid === null) {
      loaded = null;
      failure = null;
      stopped = false;
    }
  }

  function close(): void {
    const back = focusFallback(opener);
    opener = null;
    view.uid = null;
    back?.focus();
  }

  function onkeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape' && !event.defaultPrevented && pageTopLayer() === 'drawer') {
      event.preventDefault();
      close();
    }
  }

  function json(pretty: boolean): string {
    return eventJson((loaded?.entries ?? []).map((entry) => ({ name: entry.name, type: entry.field.type, text: entry.value })), pretty);
  }

  async function copy(text: string, what: string, key?: string): Promise<void> {
    if (stale) return;
    const ok = await copyText(text);
    status = ok ? `Copied ${what}.` : `Copying ${what} failed; select it and copy it with the keyboard.`;
    if (ok && key) {
      copiedKey = key;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => {
        if (copiedKey === key) copiedKey = null;
      }, 1500);
    }
  }

  function nearby(): void {
    if (stale || !loaded || !host || loaded.head._zl_t === null) return;
    view.q = appendTerm('', host.field.name, host.value, false);
    view.t = nearbyRange(loaded.head._zl_t);
    view.d = false;
    view.route = 'explore';
  }

  // The event among every event, in time order: what happened just before and after it, whatever filter found it.
  function showAmongAll(): void {
    if (stale || !loaded) return;
    view.q = '';
    view.t = null;
    view.d = false;
    view.sort = null;
    view.desc = false;
    ui.locate = loaded.uid;
    view.route = 'explore';
  }

  function filterRule(rule: RuleRow): void {
    if (stale) return;
    view.q = appendRaw(view.q, `rulekey:${quoteValue(rule.key)}`);
    view.route = 'explore';
  }

  function filterTechnique(id: string): void {
    if (stale) return;
    const term = /^[A-Za-z0-9.]+$/.test(id) ? id : quoteValue(id);
    view.q = appendRaw(view.q, `technique:${term}`);
    view.route = 'explore';
  }

  function toggleCol(fieldName: string): void {
    view.cols = toggleColumn(view.cols ?? defaultColumns(schema), fieldName);
  }

  function isLongValue(value: string): boolean {
    if (value.length > LONG_CHARS) return true;
    let lines = 1;
    let at = value.indexOf('\n');
    while (at !== -1) {
      lines++;
      if (lines > LONG_LINES) return true;
      at = value.indexOf('\n', at + 1);
    }
    return false;
  }

  function clampedValue(value: string): string {
    let lines = 1;
    let cut = value.length;
    for (let i = 0; i < value.length && i < LONG_CHARS; i++) {
      if (value[i] === '\n') {
        lines++;
        if (lines > LONG_LINES) {
          cut = i;
          break;
        }
      }
    }
    return `${value.slice(0, Math.min(cut, LONG_CHARS))}…`;
  }

  function kbLabel(value: string): string {
    return `${Math.max(1, Math.round(value.length / 1024))} KB`;
  }

  function maxDrawerWidth(): number {
    return Math.max(MIN_DRAWER_W, Math.round(window.innerWidth * 0.75));
  }

  function setDrawerWidth(next: number): void {
    const clamped = Math.min(maxDrawerWidth(), Math.max(MIN_DRAWER_W, Math.round(next)));
    document.documentElement.style.setProperty('--drawer-w', `${clamped}px`);
  }

  function startResize(event: PointerEvent): void {
    if (!element) return;
    const start = element.getBoundingClientRect().width;
    drag(event, event.currentTarget as HTMLElement, {
      move: (dx) => setDrawerWidth(start - dx),
      end: (dx) => setDrawerWidth(start - dx),
      click: () => {},
      cancel: () => setDrawerWidth(start),
    });
  }

  function resizeKey(event: KeyboardEvent): void {
    if (!element) return;
    const width = element.getBoundingClientRect().width;
    const step = event.shiftKey ? 60 : 20;
    if (event.key === 'ArrowLeft') setDrawerWidth(width + step);
    else if (event.key === 'ArrowRight') setDrawerWidth(width - step);
    else return;
    event.preventDefault();
  }
</script>

<svelte:window {onkeydown} />

{#if view.uid !== null}
  <aside class="drawer" bind:this={element} aria-label="Event details" transition:fly={{ x: 48, duration: reduced ? 0 : 120 }} onoutroend={settle}>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <span class="resize-handle" role="separator" aria-orientation="vertical" aria-label="Resize event details" tabindex="0"
      title="Drag to resize drawer; arrow keys adjust width" onpointerdown={startResize} onkeydown={resizeKey}></span>
    <div class="drawer-scroll">
    <p class="visually-hidden" aria-live="polite">{spoken}</p>
    <header>
      <div class="head-top">
        <div class="dims" aria-busy={stale}>
          <h2 tabindex="-1" bind:this={heading}>{title}</h2>
          <p class="sub">
            {#if loaded}{loaded.head._zl_t === null ? 'No time' : `${isoTime(loaded.head._zl_t)} UTC`}{/if}
          </p>
        </div>
        <button type="button" class="close" onclick={close}>Close</button>
      </div>
      {#if loaded && !failure && !stopped}
        <div class="mini-bar">
          {#if !raw}
            <label class="visually-hidden" for="drawer-field-filter">Filter fields</label>
            <input id="drawer-field-filter" type="search" placeholder="Filter fields…" autocomplete="off" spellcheck="false" bind:value={fieldFilter} />
          {/if}
          {#if ui.stepper}
            <div class="stepper" role="group" aria-label="Step events">
              <button type="button" disabled={stale || !ui.stepper.canPrev} onclick={() => ui.stepper?.prev()}>↑ Prev</button>
              <button type="button" disabled={stale || !ui.stepper.canNext} onclick={() => ui.stepper?.next()}>↓ Next</button>
            </div>
          {/if}
        </div>
      {/if}
    </header>

    {#if failure}
      <p class="note failure" role="alert">
        This event could not be read: {failure}. <button type="button" onclick={() => attempt++}>Read it again</button> If this repeats, reload the page.
      </p>
    {:else if stopped}
      <p class="note" role="status">Stopped. <button type="button" onclick={runAgain}>Run again</button></p>
    {:else if !loaded}
      <Placeholder label="Reading the event" lines={8} />
    {:else}
      <div class="dims" aria-busy={stale}>
        <div class="actions">
          <button type="button" disabled={stale} aria-pressed={raw} onclick={() => (raw = !raw)}>{raw ? 'Show fields' : 'Show JSON'}</button>
          <button type="button" disabled={stale} onclick={() => copy(json(true), 'the event as JSON', '__json__')}>{copiedKey === '__json__' ? 'Copied' : 'Copy JSON'}</button>
          {#if host && loaded.head._zl_t !== null}
            <button type="button" disabled={stale} onclick={nearby}>Events on {host.value} within 5 minutes</button>
          {/if}
          <button type="button" disabled={stale} onclick={showAmongAll} title="Clear the search and the time range, and scroll the events table to this event">Show in all events</button>
        </div>
        <p class="status" role="status">{status}</p>

        {#if loaded.rules.length}
          <section class="rules" aria-label="Detections">
            <h3>Detections</h3>
            <ul>
              {#each loaded.rules as rule (rule.rule_idx)}
                <li>
                  <span class="sev"><i style:background={levelInk(rule.level_rank)}></i>{rule.level}</span>
                  <span class="rule-title">{rule.title}</span>
                  {#if rule.techniques?.length}
                    <span class="techniques">
                      {#each rule.techniques as tech (tech)}
                        <button type="button" class="tech-pill" disabled={stale} onclick={() => filterTechnique(tech)}>{tech}</button>
                      {/each}
                    </span>
                  {/if}
                  <button type="button" class="rule-filter" disabled={stale} onclick={() => filterRule(rule)}>Filter by this rule</button>
                </li>
              {/each}
            </ul>
          </section>
        {/if}

        {#if activity && activity.guid === guid}
          <section class="activity" aria-label="Process activity">
            <h3>Process activity</h3>
            <p class="hint">What Sysmon recorded for this event's process ({activity.guid}), in place of the search when opened.</p>
            <div class="actions">
              {#each ACTIVITY as kind (kind.key)}
                <button type="button" disabled={stale || activity.counts[kind.key] === 0} onclick={() => openActivity(kind.key)}
                  data-events={activity.counts[kind.key]}>{kind.label} {activity.counts[kind.key]}</button>
              {/each}
            </div>
          </section>
        {/if}

        {#if raw}
          <pre class="json">{json(true)}</pre>
        {:else if filteredGroups.length === 0}
          <p class="note">No field name or value matches “{fieldFilter}”.</p>
        {:else}
          {#each filteredGroups as group (group.name)}
            <section class="group" aria-label={group.name}>
              <h3>{group.name}</h3>
              <dl>
                {#each group.entries as entry (entry.field.key)}
                  {@const isCol = shownColKeys.has(entry.field.key)}
                  {@const isLong = isLongValue(entry.value)}
                  {@const isExpanded = expandedValues[entry.field.key] === true}
                  <div class="entry">
                    <dt>{entry.name}</dt>
                    <dd>
                      <div class="value-col">
                        <span class="value">{isLong && !isExpanded ? clampedValue(entry.value) : entry.value}</span>
                        {#if isLong}
                          <button type="button" class="expand-val" onclick={() => (expandedValues = { ...expandedValues, [entry.field.key]: !isExpanded })}>
                            {isExpanded ? 'Collapse' : `Show full value (${kbLabel(entry.value)})`}
                          </button>
                        {/if}
                        <Decoded value={entry.value} name={entry.name} oncopy={(text, what) => copy(text, what)} />
                      </div>
                      <span class="tools">
                        <button type="button" disabled={stale} aria-label={`Filter for ${entry.name}`} onclick={() => (view.q = appendTerm(view.q, entry.field.name, entry.value, false))}>+</button>
                        <button type="button" disabled={stale} aria-label={`Filter out ${entry.name}`} onclick={() => (view.q = appendTerm(view.q, entry.field.name, entry.value, true))}>−</button>
                        <button type="button" disabled={stale} aria-pressed={isCol} aria-label={`${isCol ? 'Hide' : 'Add'} ${entry.name} column`}
                          title={isCol ? 'Hide column in Explore' : 'Add column in Explore'} onclick={() => toggleCol(entry.field.name)}>{isCol ? 'Hide col' : 'Add col'}</button>
                        <button type="button" disabled={stale} aria-label={`Copy ${entry.name}`} onclick={() => copy(entry.value, entry.name, entry.field.key)}>
                          {copiedKey === entry.field.key ? 'Copied' : 'Copy'}
                        </button>
                      </span>
                    </dd>
                  </div>
                {/each}
              </dl>
            </section>
          {/each}
        {/if}
      </div>
    {/if}
    </div>
  </aside>
{/if}

<style>
  .drawer { position: absolute; top: 0; right: 0; bottom: 0; z-index: 40; display: flex; flex-direction: column; width: min(var(--drawer-w), 100%); background: var(--panel); border-left: 1px solid var(--rule); box-shadow: -6px 0 18px rgb(0 0 0 / 0.14); }
  .drawer-scroll { flex: 1; min-height: 0; overflow: auto; padding: 0 18px 24px; }
  .resize-handle { position: absolute; top: 0; bottom: 0; left: -3px; z-index: 2; width: 6px; cursor: col-resize; touch-action: none; }
  .resize-handle:hover, .resize-handle:focus-visible { background: var(--signal); opacity: 0.45; outline: none; }
  header { position: sticky; top: 0; z-index: 1; display: grid; gap: 8px; padding: 14px 0 10px; background: var(--panel); border-bottom: 1px solid var(--rule); }
  .head-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
  .mini-bar { display: flex; align-items: center; gap: 8px; }
  .mini-bar input { flex: 1; min-width: 0; height: 28px; font: 400 var(--t-13) / 1.4 var(--sans); color: var(--ink); background: var(--paper); border: 1px solid var(--rule); border-radius: var(--radius); padding: 2px 8px; }
  .stepper { display: inline-flex; gap: 4px; flex: none; }
  .stepper button { min-height: 28px; padding: 2px 8px; font-size: var(--t-12); white-space: nowrap; }
  h2 { margin: 0; width: fit-content; font-size: var(--t-18); font-weight: 600; }
  h2:focus { outline: none; }
  h2:focus-visible { outline: 2px solid var(--signal); outline-offset: 2px; }
  .sub { margin: 2px 0 0; font: 400 var(--t-13) / 1.4 var(--mono); color: var(--ink-2); }
  h3 { font-size: var(--t-13); font-weight: 600; color: var(--ink-2); margin: 18px 0 6px; }
  button { background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 3px 10px; cursor: pointer; }
  button:disabled { cursor: default; opacity: 0.5; }
  .actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
  .hint { margin: 0 0 6px; font-size: var(--t-12); color: var(--ink-2); overflow-wrap: anywhere; }
  .status { min-height: 1.2em; margin: 6px 0 0; font-size: var(--t-12); color: var(--ink-2); }
  .note { margin: 14px 0; color: var(--ink-2); }
  .failure { color: var(--danger); }
  .rules ul { list-style: none; margin: 0; padding: 0; }
  .rules li { display: grid; grid-template-columns: 110px minmax(0, 1fr) auto; gap: 4px 10px; align-items: baseline; padding: 6px 0; border-bottom: 1px solid color-mix(in srgb, var(--rule) 60%, transparent); }
  .rules li .rule-filter { grid-column: 3; grid-row: 1 / span 2; align-self: center; font-size: var(--t-12); }
  .sev { display: inline-flex; align-items: center; gap: 6px; font-size: var(--t-13); }
  .sev i { display: inline-block; width: 8px; height: 8px; border-radius: 1px; }
  .rule-title { font-weight: 600; }
  .techniques { grid-column: 2; display: flex; flex-wrap: wrap; gap: 4px; }
  .tech-pill { padding: 0 6px; min-height: 20px; font: 400 var(--t-12) / 1.4 var(--mono); color: var(--signal); border-color: color-mix(in srgb, var(--signal) 45%, var(--rule)); border-radius: 999px; }
  .tech-pill:hover { border-color: var(--signal); }
  dl { margin: 0; }
  .entry { display: grid; grid-template-columns: minmax(110px, 34%) minmax(0, 1fr); gap: 10px; padding: 4px 0; border-bottom: 1px solid color-mix(in srgb, var(--rule) 45%, transparent); }
  dt { font-size: var(--t-13); color: var(--ink-2); overflow-wrap: anywhere; }
  dd { margin: 0; display: flex; gap: 6px; align-items: flex-start; }
  .value-col { flex: 1; min-width: 0; }
  .value { display: block; font: 400 var(--t-13) / 1.45 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; }
  .expand-val { margin-top: 4px; padding: 1px 8px; min-height: 22px; font-size: var(--t-12); color: var(--signal); border-color: color-mix(in srgb, var(--signal) 45%, var(--rule)); }
  .tools { display: inline-flex; flex-wrap: wrap; justify-content: flex-end; gap: 2px; opacity: 0; flex: none; }
  .entry:hover .tools, .entry:focus-within .tools { opacity: 1; }
  .tools button { min-width: 24px; min-height: 24px; padding: 0 6px; font-size: var(--t-12); border-color: transparent; white-space: nowrap; }
  .tools button[aria-pressed='true'] { color: var(--signal); }
  .tools button:hover { border-color: var(--rule); }
  .json { margin: 14px 0 0; padding: 12px; background: var(--paper); border: 1px solid var(--rule); border-radius: var(--radius); font: 400 var(--t-13) / 1.45 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; }
  .visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  @media (max-width: 720px) {
    .resize-handle { display: none; }
    .entry { grid-template-columns: minmax(0, 1fr); gap: 2px; }
    dt { font-size: var(--t-12); }
  }
  @media (hover: none) {
    .tools { opacity: 1; }
  }
</style>
