<script lang="ts">
  import { onDestroy, tick, untrack } from 'svelte';
  import type { Db } from '../engine/db';
  import { isSuperseded } from '../engine/queries';
  import type { Schema } from '../engine/schema';
  import { formatRange } from '../explore/histogram';
  import { suggestValuesSql } from '../explore/sidebar';
  import { compile } from '../search/compile';
  import { chips, type Completion, completionAt, editable, fieldSuggestions, lookupField, quoteValue, removeSpans, shownQuery } from '../search/edit';
  import { parse } from '../search/parse';
  import { SHORTCUTS, SYNTAX } from '../search/shortcuts';
  import { SearchError } from '../search/tokens';
  import type { QueryState } from '../state/query.svelte';
  import { view } from '../state/view.svelte';
  import { pageTopLayer } from './layers';
  import { ui } from './ui.svelte';

  let { db, schema, query }: { db: Db; schema: Schema; query: QueryState } = $props();

  let input: HTMLInputElement;
  let chipList = $state<HTMLUListElement>();
  let helpEl = $state<HTMLElement>();
  let syntaxBtn = $state<HTMLButtonElement>();
  let historyEl = $state<HTMLElement>();
  let historyBtn = $state<HTMLButtonElement>();
  let historyOpen = $state(false);
  let history = $state<string[]>([]);
  const HISTORY_LIMIT = 10;
  let draft = $state('');
  // A draft that was submitted but does not compile; the committed search's own error comes from the query state.
  let draftError = $state<SearchError | null>(null);
  const error = $derived(draftError ?? query.error);
  let options = $state<string[]>([]);
  let active = $state(-1);
  let context: Completion | null = null;
  let lookup = 0;
  let lookupTimer: ReturnType<typeof setTimeout> | undefined;
  let failure = $state<{ field: string; message: string } | null>(null);

  const items = $derived(chips(view.q));
  const activeFilterCount = $derived(items.length + (view.t ? 1 : 0) + (view.d ? 1 : 0));
  // The box cannot hold a line break, so such a query is shown but never edited through it.
  const locked = $derived(!editable(view.q));
  const dirty = $derived(!locked && draft.trim() !== view.q.trim());

  function remember(q: string): void {
    const trimmed = q.trim();
    if (!trimmed) return;
    history = [trimmed, ...history.filter((item) => item !== trimmed)].slice(0, HISTORY_LIMIT);
  }

  /** Whether a draft compiles, before it becomes the committed search. */
  function check(text: string): SearchError | null {
    try {
      compile(parse(text), schema);
      return null;
    } catch (problem) {
      if (problem instanceof SearchError) return problem;
      throw problem;
    }
  }

  // The committed query also changes from outside: the sidebar, the event view, Back.
  $effect(() => {
    const committed = view.q;
    draft = locked ? shownQuery(committed) : committed;
    draftError = null;
    // A lookup failure belongs to the text it was typed in.
    failure = null;
    if (committed.trim()) untrack(() => remember(committed));
    if (locked) closeOptions();
  });

  // Dismiss #search-help or history popover on pointerdown outside.
  $effect(() => {
    if (!ui.help && !historyOpen) return;
    const outside = (event: PointerEvent) => {
      const target = event.target as Element | null;
      const inHelpTrigger = target?.closest?.('[data-help-trigger]') != null;
      if (ui.help && !helpEl?.contains(target) && !syntaxBtn?.contains(target) && !inHelpTrigger) ui.help = false;
      if (historyOpen && !historyEl?.contains(target) && !historyBtn?.contains(target)) historyOpen = false;
    };
    window.addEventListener('pointerdown', outside, true);
    return () => window.removeEventListener('pointerdown', outside, true);
  });

  // Close history popover on Escape before lower layers.
  $effect(() => {
    if (!historyOpen) return;
    const onEscape = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      if (pageTopLayer() !== null) return;
      event.preventDefault();
      event.stopPropagation();
      historyOpen = false;
      historyBtn?.focus();
    };
    window.addEventListener('keydown', onEscape, true);
    return () => window.removeEventListener('keydown', onEscape, true);
  });

  onDestroy(() => {
    clearTimeout(lookupTimer);
    db.cancel('suggest');
  });

  // Bumping the ticket also drops a lookup still in flight, so it cannot reopen the list.
  function closeOptions(): void {
    lookup += 1;
    clearTimeout(lookupTimer);
    // A lookup nobody wants must not hold the connection when a search is submitted.
    db.cancel('suggest');
    options = [];
    active = -1;
  }

  /** Remove a filter and keep the keyboard where it was: the next chip, or the search box when none is left. */
  async function removeChip(index: number, remove: () => void): Promise<void> {
    remove();
    await tick();
    const buttons = chipList ? [...chipList.querySelectorAll('button')] : [];
    (buttons[Math.min(index, buttons.length - 1)] ?? input).focus();
  }

  function submit(): void {
    if (locked) return;
    closeOptions();
    historyOpen = false;
    failure = null;
    draftError = check(draft);
    if (!draftError) {
      const next = draft.trim();
      if (next) remember(next);
      view.q = next;
    }
  }

  function clearAllFilters(): void {
    view.q = '';
    view.t = null;
    view.d = false;
    input?.focus();
  }

  function insertExample(example: string): void {
    if (locked) return;
    draft = draft.trim() ? `${draft.trim()} ${example}` : example;
    draftError = null;
    ui.help = false;
    void tick().then(() => {
      input?.focus();
      input?.setSelectionRange(draft.length, draft.length);
    });
  }

  function pickHistory(entry: string): void {
    historyOpen = false;
    draft = entry;
    draftError = null;
    view.q = entry;
    input?.focus();
  }

  function suggest(): void {
    if (locked) return;
    const caret = input.selectionStart ?? draft.length;
    context = completionAt(draft, caret);
    // A failed lookup speaks only for its own field; once the caret is elsewhere the line is stale.
    if (failure && lookupField(context) !== failure.field) failure = null;
    // Value suggestions stay up while the next lookup runs, so typing a prefix does not make them flicker.
    lookup += 1;
    clearTimeout(lookupTimer);
    active = -1;
    if (!context || context.kind === 'field') options = [];
    const ticket = lookup;
    if (!context) return;
    if (context.kind === 'field') {
      options = fieldSuggestions(context.prefix, schema);
      return;
    }
    const name = context.field;
    const field = schema.find(name);
    if (!field) return;
    clearTimeout(lookupTimer);
    const prefix = context.prefix;
    lookupTimer = setTimeout(() => {
      db.rows<{ v: string }>(suggestValuesSql(field, prefix), { lane: 'suggest' }).then(
        (rows) => {
          if (ticket === lookup) {
            options = rows.map((row) => row.v);
            failure = null;
          }
        },
        (problem: unknown) => {
          if (ticket === lookup && !isSuperseded(problem)) {
            failure = { field: name, message: `Could not look up values for ${field.name}: ${problem instanceof Error ? problem.message : String(problem)}` };
          }
        },
      );
    }, 150);
  }

  function accept(option: string): void {
    if (!context) return;
    const insert = context.kind === 'field' ? `${option}:` : /^[\w.@-]+$/.test(option) ? option : quoteValue(option);
    draft = draft.slice(0, context.start) + insert + draft.slice(context.end);
    const caret = context.start + insert.length;
    closeOptions();
    draftError = null;
    queueMicrotask(() => {
      input.focus();
      input.setSelectionRange(caret, caret);
    });
  }

  function onkeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape' && event.defaultPrevented) return;
    if (locked) {
      if (event.key === 'Escape' && pageTopLayer() === 'help') {
        ui.help = false;
        event.preventDefault();
      } else if (event.key === 'Enter') {
        event.preventDefault();
      }
      return;
    }
    if (options.length && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
      event.preventDefault();
      const step = event.key === 'ArrowDown' ? 1 : -1;
      active = (active + step + options.length) % options.length;
      const targetId = `search-option-${active}`;
      void tick().then(() => document.getElementById(targetId)?.scrollIntoView({ block: 'nearest' }));
    } else if (options.length && active >= 0 && (event.key === 'Tab' || event.key === 'Enter')) {
      event.preventDefault();
      accept(options[active]);
    } else if (options.length && event.key === 'Tab') {
      closeOptions();
    } else if (event.key === 'Enter') {
      event.preventDefault();
      submit();
    } else if (event.key === 'Escape') {
      if (options.length) {
        closeOptions();
        event.stopPropagation();
      } else if (draft !== view.q) {
        draft = view.q;
        draftError = null;
        event.stopPropagation();
      } else if (pageTopLayer() === 'help') {
        ui.help = false;
      } else {
        return;
      }
      event.preventDefault();
    }
  }

  // The caret has moved by key-up, so the completion context is current again.
  function onkeyup(event: KeyboardEvent): void {
    if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) void suggest();
  }
</script>

<div class="search" role="search">
  <div class="field">
    <label class="visually-hidden" for="search-input">Search events</label>
    <input
      id="search-input"
      class:dirty
      bind:this={input}
      bind:value={draft}
      type="text"
      spellcheck="false"
      autocomplete="off"
      placeholder="Search events, for example host:DC01 -EventID:4634 powershell"
      role="combobox"
      aria-autocomplete="list"
      aria-expanded={options.length > 0}
      aria-controls={options.length ? 'search-options' : undefined}
      aria-activedescendant={active >= 0 ? `search-option-${active}` : undefined}
      readonly={locked}
      aria-invalid={error ? 'true' : undefined}
      aria-describedby={[error ? 'search-error' : '', locked ? 'search-locked' : ''].join(' ').trim() || undefined}
      oninput={suggest}
      onclick={suggest}
      {onkeydown}
      {onkeyup}
      onblur={closeOptions}
    />
    {#if dirty}
      <button type="button" class="apply-hint" onclick={submit}>Apply</button>
    {/if}
    {#if history.length > 0}
      <button type="button" class="syntax" bind:this={historyBtn} aria-expanded={historyOpen} aria-controls={historyOpen ? 'search-history' : undefined}
        onclick={() => { ui.help = false; historyOpen = !historyOpen; }}>History</button>
    {/if}
    <button type="button" class="syntax" bind:this={syntaxBtn} aria-expanded={ui.help} aria-controls={ui.help ? 'search-help' : undefined}
      onclick={() => { historyOpen = false; ui.help = !ui.help; }}>Syntax</button>
    {#if historyOpen}
      <section id="search-history" class="history" aria-label="Recent searches" bind:this={historyEl}>
        <div class="pop-head">
          <strong>Recent searches</strong>
          <button type="button" class="pop-close" onclick={() => { historyOpen = false; historyBtn?.focus(); }}>Close</button>
        </div>
        <ul>
          {#each history as entry (entry)}
            <li><button type="button" onclick={() => pickHistory(entry)}>{entry}</button></li>
          {/each}
        </ul>
      </section>
    {/if}
    {#if options.length}
      <ul id="search-options" role="listbox" aria-label="Suggestions">
        {#each options as option, i (option)}
          <li id={`search-option-${i}`} role="option" aria-selected={i === active} onmousedown={(event) => { event.preventDefault(); accept(option); }}>{option}</li>
        {/each}
      </ul>
    {/if}
  </div>
  {#if locked}
    <p id="search-locked" class="locked">
      This search holds a value with line breaks, which the search box cannot edit. Remove terms with their ×, or clear the search.
      <button type="button" onclick={() => (view.q = '')}>Clear search</button>
    </p>
  {/if}
  {#if query.slow && !error}
    <p class="slow">{query.slow}</p>
  {/if}
  {#if error}
    <p id="search-error" class="error" role="alert">{error.message} (at character {error.start + 1}).</p>
  {:else if failure}
    <p class="error" role="alert">{failure.message}</p>
  {/if}
  {#if activeFilterCount}
    <div class="chips-bar">
      <ul class="chips" aria-label="Active filters" bind:this={chipList}>
        {#each items as chip, i (chip.start)}
          <li>
            <span>{chip.negated ? 'not ' : ''}{shownQuery(chip.label)}</span>
            <button type="button" aria-label={`Remove ${chip.negated ? 'not ' : ''}${shownQuery(chip.label)}`} onclick={() => removeChip(i, () => (view.q = removeSpans(view.q, [[chip.start, chip.end]])))}>×</button>
          </li>
        {/each}
        {#if view.t}
          <li>
            <span>{formatRange(view.t)} UTC</span>
            <button type="button" aria-label="Remove the time range" onclick={() => removeChip(items.length, () => (view.t = null))}>×</button>
          </li>
        {/if}
        {#if view.d}
          <li>
            <span>Detections only</span>
            <button type="button" aria-label="Show events without detections too" onclick={() => removeChip(items.length + (view.t ? 1 : 0), () => (view.d = false))}>×</button>
          </li>
        {/if}
      </ul>
      {#if activeFilterCount >= 2}
        <button type="button" class="clear-all" onclick={clearAllFilters}>Clear all</button>
      {/if}
    </div>
  {/if}
  {#if ui.help}
    <section id="search-help" class="help" aria-label="Search syntax" bind:this={helpEl}>
      <div class="pop-head">
        <strong>Search syntax &amp; shortcuts</strong>
        <button type="button" class="pop-close" onclick={() => { ui.help = false; syntaxBtn?.focus(); }}>Close</button>
      </div>
      <table>
        <tbody>
          <tr><th colspan="2" scope="colgroup">Search syntax (click an example to insert)</th></tr>
          {#each SYNTAX as row}
            <tr>
              <th scope="row"><button type="button" class="example" onclick={() => insertExample(row.pattern)}><code>{row.pattern}</code></button></th>
              <td>{row.meaning}</td>
            </tr>
          {/each}
        </tbody>
        <tbody>
          <tr><th colspan="2" scope="colgroup">Shortcuts</th></tr>
          {#each SHORTCUTS as row}
            <tr>
              <th scope="row"><button type="button" class="example" onclick={() => insertExample(row.example)}><code>{row.example}</code></button></th>
              <td>{`${row.description}${row.fields ? ` Fields: ${row.fields.join(', ')}.` : ''}`}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      <p>Keys: / searches, ? shows this help, Esc closes, j and k move through events, Enter opens one.</p>
    </section>
  {/if}
</div>

<style>
  .search { position: relative; flex: 1; min-width: 0; }
  .field { display: flex; gap: 6px; position: relative; }
  input { flex: 1; min-width: 0; font: 400 var(--t-15) / 1.4 var(--mono); color: var(--ink); background: var(--paper); border: 1px solid var(--rule); border-radius: var(--radius); padding: 7px 10px; }
  input.dirty { border-color: var(--signal); }
  input[aria-invalid='true'] { border-color: var(--danger); }
  input[readonly] { background: var(--panel); border-style: dashed; }
  .apply-hint { background: none; border: 1px solid var(--signal); border-radius: var(--radius); padding: 0 10px; cursor: pointer; color: var(--signal); font-size: var(--t-13); font-weight: 600; white-space: nowrap; }
  .locked, .slow { margin: 6px 0 0; font-size: var(--t-13); color: var(--ink-2); }
  .locked button { margin-left: 6px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); min-height: 24px; padding: 1px 8px; cursor: pointer; color: var(--ink); }
  .syntax { background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 0 10px; cursor: pointer; color: var(--ink-2); white-space: nowrap; }
  .syntax:hover { color: var(--ink); }
  [role='listbox'] { position: absolute; top: 100%; left: 0; right: 0; z-index: 20; list-style: none; margin: 4px 0 0; padding: 4px; background: var(--panel); border: 1px solid var(--rule); border-radius: var(--radius); max-height: 18rem; overflow: auto; }
  [role='option'] { padding: 4px 8px; font: 400 var(--t-13) / 1.4 var(--mono); cursor: pointer; overflow-wrap: anywhere; }
  [role='option'][aria-selected='true'] { background: color-mix(in srgb, var(--signal) 16%, transparent); }
  .error { color: var(--danger); margin: 6px 0 0; font-size: var(--t-13); }
  .chips-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 8px 0 0; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; list-style: none; margin: 0; padding: 0; }
  .chips li { max-width: 100%; display: inline-flex; align-items: center; gap: 4px; font: 400 var(--t-12) / 1.6 var(--mono); border: 1px solid var(--rule); border-radius: var(--radius); padding: 0 2px 0 8px; background: var(--paper); }
  .chips button { background: none; border: 0; cursor: pointer; padding: 0 6px; color: var(--ink-2); min-width: 24px; min-height: 24px; }
  .clear-all { background: none; border: 1px solid var(--rule); border-radius: var(--radius); min-height: 24px; padding: 0 8px; font-size: var(--t-12); color: var(--ink-2); cursor: pointer; }
  .clear-all:hover { border-color: var(--signal); color: var(--ink); }
  .help, .history { max-height: 70vh; overflow: auto; position: absolute; z-index: 15; top: 100%; right: 0; margin-top: 6px; padding: 12px 16px; background: var(--panel); border: 1px solid var(--rule); border-radius: var(--radius); box-shadow: 0 6px 24px rgb(0 0 0 / 0.16); font-size: var(--t-13); }
  .help { width: min(44rem, 100%); }
  .history { width: min(32rem, 100%); }
  .pop-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 8px; }
  .pop-close { background: none; border: 1px solid var(--rule); border-radius: var(--radius); min-height: 24px; padding: 1px 8px; font-size: var(--t-12); cursor: pointer; }
  .history ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; }
  .history li button { width: 100%; text-align: left; background: var(--paper); border: 1px solid var(--rule); border-radius: var(--radius); padding: 4px 8px; font: 400 var(--t-13) / 1.4 var(--mono); cursor: pointer; overflow-wrap: anywhere; }
  .history li button:hover { border-color: var(--signal); }
  .help table { border-collapse: collapse; width: 100%; margin-bottom: 10px; }
  .help th[scope='colgroup'] { text-align: left; font-weight: 600; padding: 8px 0 4px; }
  .help th { text-align: left; font-weight: 400; padding: 3px 12px 3px 0; white-space: nowrap; vertical-align: top; }
  .help td { padding: 3px 0; color: var(--ink-2); }
  .example { background: var(--paper); border: 1px solid var(--rule); border-radius: var(--radius); padding: 1px 6px; min-height: 22px; cursor: pointer; text-align: left; }
  .example:hover { border-color: var(--signal); color: var(--signal); }
  .chips span { overflow-wrap: anywhere; }
  @media (max-width: 720px) {
    .help tr { display: block; padding: 4px 0; }
    .help th, .help td { display: block; padding: 0; white-space: normal; overflow-wrap: anywhere; }
  }
  code { font-family: var(--mono); }
  .visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
