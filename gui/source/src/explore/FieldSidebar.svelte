<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import type { Db } from '../engine/db';
  import type { Manifest } from '../engine/manifest';
  import type { Field, Schema } from '../engine/schema';
  import { view } from '../state/view.svelte';
  import { pageTopLayer } from '../ui/layers';
  import { closeFields, ui } from '../ui/ui.svelte';
  import { toggleColumn } from './columns';
  import FacetValues from './FacetValues.svelte';
  import { filterFields, percent } from './sidebar';

  let { db, schema, manifest, where, columns, collapsed = false }: {
    db: Db; schema: Schema; manifest: Manifest; where: string; columns: Field[]; collapsed?: boolean;
  } = $props();

  let text = $state('');
  let open = $state<string[]>([]);

  const shownKeys = $derived(new Set(columns.map((field) => field.key)));
  const list = $derived(filterFields(schema.fields, text, columns.map((field) => field.name)));

  let filterInput = $state<HTMLInputElement | null>(null);

  // Narrow screens show the panel as an overlay: put the keyboard inside it.
  $effect(() => {
    if (ui.fieldsOpen && window.matchMedia('(max-width: 720px)').matches) filterInput?.focus();
  });

  // Wide, the panel is part of the page and never a layer: leaving it flagged open would
  // bring the sheet back the next time the screen narrows.
  onMount(() => {
    const narrow = window.matchMedia('(max-width: 720px)');
    const widen = () => {
      if (!narrow.matches) ui.fieldsOpen = false;
    };
    narrow.addEventListener('change', widen);
    return () => narrow.removeEventListener('change', widen);
  });

  const close = closeFields;

  // A sheet on a phone is modal: while it is open the rest of the page cannot be reached,
  // by touch, by Tab or by a screen reader's virtual cursor.
  let sidebar = $state<HTMLElement>();
  let narrow = $state(false);
  $effect(() => {
    const query = window.matchMedia('(max-width: 720px)');
    narrow = query.matches;
    const sync = () => (narrow = query.matches);
    query.addEventListener('change', sync);
    return () => query.removeEventListener('change', sync);
  });
  $effect(() => {
    if (!ui.fieldsOpen || !narrow || !sidebar) return;
    const held: Element[] = [];
    // Everything beside the sheet, and beside each of its ancestors, except the sheet and its scrim.
    for (let node: Element | null = sidebar; node && node !== document.body; node = node.parentElement) {
      for (const sibling of node.parentElement?.children ?? []) {
        if (sibling === node || sibling.hasAttribute('inert') || sibling.hasAttribute('data-sheet')) continue;
        if (sibling.tagName === 'SCRIPT' || sibling.tagName === 'STYLE') continue;
        sibling.setAttribute('inert', '');
        held.push(sibling);
      }
    }
    return () => held.forEach((element) => element.removeAttribute('inert'));
  });

  // Leaving Explore must not leave a sheet flagged open, which would count as a layer on other views.
  onDestroy(() => {
    ui.fieldsOpen = false;
  });

  function toggle(field: Field): void {
    open = open.includes(field.key) ? open.filter((key) => key !== field.key) : [...open, field.key];
  }
</script>

{#if ui.fieldsOpen && narrow}
  <button type="button" class="scrim" data-sheet aria-label="Close fields" onclick={close}></button>
{/if}
<aside id="field-sidebar" class="sidebar" class:open={ui.fieldsOpen} class:collapsed aria-label="Fields" data-sheet bind:this={sidebar}>
  <div class="head">
    <div class="title">
      <h2>Fields</h2>
      <div class="title-actions">
        {#if open.length > 0}<button type="button" class="collapse-all" onclick={() => (open = [])}>Collapse all</button>{/if}
        <button type="button" class="close" onclick={close}>Close</button>
      </div>
    </div>
    <label class="visually-hidden" for="field-filter">Filter fields</label>
    <input id="field-filter" type="search" placeholder="Filter fields" autocomplete="off" spellcheck="false" bind:value={text}
      bind:this={filterInput}
      onkeydown={(event) => {
        if (event.key !== 'Escape' || event.defaultPrevented) return;
        // Help sits above the panel; the drawer is left to its own handler on the window.
        const layer = pageTopLayer();
        if (layer === 'help') ui.help = false;
        else if (layer === 'fields') close();
        else return;
        event.preventDefault();
        event.stopPropagation();
      }}
    />
  </div>
  {#if list.length === 0}
    <p class="empty">No field name contains “{text}”.</p>
  {/if}
  <ul>
    {#each list as field (field.key)}
      {@const isShown = shownKeys.has(field.key)}
      <li>
        <div class="field-row">
          <button type="button" class="field" aria-expanded={open.includes(field.key)} onclick={() => toggle(field)}>
            <span class="name">{field.name}</span>
            {#if isShown}<span class="shown">column</span>{/if}
            <span class="count" title={`${field.count.toLocaleString('en-US')} of ${manifest.totals.events.toLocaleString('en-US')} events have this field`}>
              {percent(field.count, manifest.totals.events)}
            </span>
          </button>
          <button type="button" class="col-toggle" class:on={isShown} aria-pressed={isShown}
            aria-label={`${isShown ? 'Hide' : 'Show'} ${field.name} column`}
            title={isShown ? 'Hide column' : 'Add as column'}
            onclick={(event) => {
              event.stopPropagation();
              view.cols = toggleColumn(columns.map((f) => f.name), field.name);
            }}>{isShown ? '✓' : '+'}</button>
        </div>
        {#if open.includes(field.key)}
          <FacetValues
            {db}
            {field}
            {where}
            shown={isShown}
            ontoggle={() => (view.cols = toggleColumn(columns.map((f) => f.name), field.name))}
          />
        {/if}
      </li>
    {/each}
  </ul>
</aside>

<style>
  .sidebar { min-height: 0; overflow: auto; background: var(--panel); border-right: 1px solid var(--rule); padding: 0 12px 16px; }
  .head { position: sticky; top: 0; background: var(--panel); padding: 12px 0 8px; z-index: 1; }
  .title { display: flex; align-items: center; justify-content: space-between; gap: 6px; margin-bottom: 8px; }
  .title-actions { display: inline-flex; align-items: center; gap: 4px; }
  h2 { font-size: var(--t-15); font-weight: 600; margin: 0; }
  .collapse-all { background: none; border: 1px solid var(--rule); border-radius: var(--radius); min-height: 22px; padding: 1px 6px; font-size: var(--t-12); color: var(--ink-2); cursor: pointer; }
  .collapse-all:hover { color: var(--ink); }
  .close { display: none; background: none; border: 1px solid var(--rule); border-radius: var(--radius); min-height: 24px; padding: 2px 10px; cursor: pointer; }
  input { width: 100%; font: 400 var(--t-13) / 1.4 var(--sans); color: var(--ink); background: var(--paper); border: 1px solid var(--rule); border-radius: var(--radius); padding: 5px 8px; }
  ul { list-style: none; margin: 0; padding: 0; }
  .field-row { display: flex; align-items: center; gap: 2px; }
  .field { flex: 1; min-width: 0; display: flex; gap: 6px; align-items: baseline; background: none; border: 0; padding: 4px 2px; cursor: pointer; text-align: left; border-radius: var(--radius); }
  .field:hover { background: color-mix(in srgb, var(--signal) 8%, transparent); }
  .col-toggle { flex: none; width: 22px; height: 22px; padding: 0; background: none; border: 1px solid transparent; border-radius: var(--radius); font-size: var(--t-12); color: var(--ink-2); cursor: pointer; line-height: 1; }
  .col-toggle:hover { border-color: var(--rule); color: var(--ink); }
  .col-toggle.on { color: var(--signal); }
  .name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: var(--t-13); }
  .field[aria-expanded='true'] .name { font-weight: 600; }
  .shown { font-size: var(--t-12); color: var(--signal); }
  .count { font-size: var(--t-12); color: var(--ink-2); }
  .empty { font-size: var(--t-13); color: var(--ink-2); }
  .visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  @media (min-width: 720.01px) {
    .sidebar.collapsed { display: none; }
  }
  @media (max-width: 720px) {
    .sidebar { display: none; position: fixed; inset: 0 auto 0 0; width: min(320px, 85vw); z-index: 50; box-shadow: 4px 0 16px rgb(0 0 0 / 0.18); }
    .sidebar.open { display: block; }
    .close { display: inline-block; }
    .scrim { position: fixed; inset: 0; z-index: 45; padding: 0; border: 0; cursor: default; background: var(--scrim); }
  }
</style>
