<script lang="ts" generics="T extends object">
  import { onDestroy } from 'svelte';
  import FilterCell from './FilterCell.svelte';
  import Placeholder from './Placeholder.svelte';
  import { copyText } from './clipboard';
  import { download } from './download';
  import { formatCount } from './format';
  import { applyLocalCell, cellHint, formatLocalCell, type LocalColumn, localCellText, localCsv, type LocalSort, localSchema, type TableColumn } from './localFilters';

  let {
    id, columns, rows, pending, answered, filters = $bindable(''), sort = $bindable(null), order, pivot, empty, missing = '', loading = 'Loading', exclude,
  }: {
    id: string;
    columns: TableColumn<T>[];
    rows: T[];
    pending: boolean;
    /** Whether the rows answer the table's current question; until then the table holds no row count. */
    answered: boolean;
    /** The table's own column filters, in the search grammar over its columns. */
    filters?: string;
    sort?: LocalSort | null;
    /** The order with no column picked, for the header to show. */
    order: LocalSort;
    /** The first column opens a row's events: how many there are, when the table knows, and how to open them. */
    pivot: { events?: (row: T) => number; open: (row: T) => void; title: (row: T) => string };
    /** What the table says when it has no row. */
    empty: string;
    /** How a missing text value reads; empty leaves the cell blank. */
    missing?: string;
    /** What the table says while its first answer is on its way. */
    loading?: string;
    /** Optional action to exclude a row's value from the search. */
    exclude?: (row: T) => void;
  } = $props();

  const PAGE_STEP = 200;

  let problem = $state<string | null>(null);
  let visibleCount = $state(PAGE_STEP);
  let copiedIndex = $state<number | null>(null);
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;
  const schema = $derived(localSchema(columns.map((c) => c.column)));
  const shownSort = $derived(sort ?? order);
  const shownRows = $derived(rows.slice(0, visibleCount));
  const remaining = $derived(Math.max(0, rows.length - visibleCount));

  onDestroy(() => clearTimeout(copiedTimer));

  $effect(() => {
    void rows;
    visibleCount = PAGE_STEP;
  });

  function value(row: T, name: string): unknown {
    return (row as Record<string, unknown>)[name];
  }

  function cell(row: T, column: TableColumn<T>): string {
    return formatLocalCell(row, column, missing);
  }

  function apply(column: LocalColumn, text: string): string | null {
    const result = applyLocalCell(filters, column, text, schema);
    if ('problem' in result) return result.problem;
    filters = result.query;
    return null;
  }

  // A count is most telling from the largest down, a value or a time from the start.
  function sortBy(column: LocalColumn): void {
    if (shownSort.column === column.name) sort = { column: column.name, desc: !shownSort.desc };
    else sort = { column: column.name, desc: column.type === 'number' };
  }

  function ariaSort(column: LocalColumn): 'ascending' | 'descending' | undefined {
    return shownSort.column === column.name ? (shownSort.desc ? 'descending' : 'ascending') : undefined;
  }

  async function copyRowValue(index: number, row: T, column: TableColumn<T>): Promise<void> {
    if (await copyText(cell(row, column))) {
      copiedIndex = index;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => {
        if (copiedIndex === index) copiedIndex = null;
      }, 1500);
    }
  }

  function exportCsv(): void {
    download(`${id || 'table'}.csv`, [localCsv(columns, rows, missing)], 'text/csv;charset=utf-8');
  }

  function onscroll(event: Event): void {
    if (remaining <= 0) return;
    const el = event.currentTarget as HTMLElement;
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 120) {
      visibleCount = Math.min(rows.length, visibleCount + PAGE_STEP);
    }
  }
</script>

{#if problem}<p class="note failure" role="alert">{problem}</p>{/if}
{#if filters !== '' || (answered && rows.length > 0)}
  <div class="local-bar">
    {#if filters !== ''}
      <button type="button" onclick={() => (filters = '')}>Clear filters</button>
    {/if}
    {#if answered && rows.length > 0}
      <button type="button" disabled={pending} onclick={exportCsv}>Export CSV</button>
    {/if}
  </div>
{/if}
<div class="wrap" {onscroll}>
  <table {id} data-rows={pending || !answered ? '' : rows.length} class:stale={pending && answered} aria-busy={pending}>
    <thead>
      <tr>
        {#each columns as { column, label } (column.name)}
          <th scope="col" class:num={column.type === 'number'} aria-sort={ariaSort(column)}>
            <button type="button" class="sort" aria-label={`Sort by ${label}`} onclick={() => sortBy(column)}>{label}{ariaSort(column) === 'descending' ? ' ↓' : ariaSort(column) === 'ascending' ? ' ↑' : ''}</button>
            <FilterCell {label} text={localCellText(filters, column)} apply={(text) => apply(column, text)} onclear={() => apply(column, '')}
              onproblem={(next) => (problem = next)} hint={cellHint(column.type)} />
          </th>
        {/each}
      </tr>
    </thead>
    <tbody>
      {#each shownRows as row, i (i)}
        <tr>
          {#each columns as column, j (column.column.name)}
            {@const raw = value(row, column.column.name)}
            {@const textVal = cell(row, column)}
            <td
              class:num={column.column.type === 'number'}
              class:time={column.column.type === 'time'}
              class:missing={column.column.type === 'text' && (raw === null || raw === '')}
              class:has-detections={column.column.name === 'detections' && Number(raw) > 0}
            >
              {#if j === 0}
                <div class="first-cell">
                  <button type="button" class="value" data-events={pivot.events?.(row)} disabled={pending} title={pivot.title(row)} onclick={() => pivot.open(row)}>{textVal || '(missing)'}</button>
                  <span class="row-tools">
                    <button type="button" class="tool" aria-label={`Copy ${textVal || '(missing)'}`} onclick={() => copyRowValue(i, row, column)}>{copiedIndex === i ? 'Copied' : 'Copy'}</button>
                    {#if exclude}
                      <button type="button" class="tool" aria-label={`Exclude ${textVal || '(missing)'}`} onclick={() => exclude(row)}>−</button>
                    {/if}
                  </span>
                </div>
              {:else}
                {textVal}
              {/if}
            </td>
          {/each}
        </tr>
      {:else}
        {#if !pending}<tr><td colspan={columns.length} class="note">{empty}</td></tr>
        {:else if !answered}<tr><td colspan={columns.length}><Placeholder label={loading} /></td></tr>{/if}
      {/each}
    </tbody>
  </table>
  {#if remaining > 0}
    <div class="more">
      <button type="button" onclick={() => (visibleCount = Math.min(rows.length, visibleCount + PAGE_STEP))}>
        Show more ({formatCount(remaining)} remaining)
      </button>
    </div>
  {/if}
</div>

<style>
  .local-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 6px; margin: 4px 0 6px; }
  .local-bar button, .more button { min-height: 26px; padding: 2px 10px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); font-size: var(--t-12); cursor: pointer; color: var(--ink-2); }
  .local-bar button:hover, .more button:hover { border-color: var(--signal); color: var(--ink); }
  .local-bar button:disabled { opacity: 0.5; cursor: default; }
  .note { margin: 6px 0; color: var(--ink-2); font-size: var(--t-13); }
  .failure { color: var(--danger); }
  .wrap { max-height: 70vh; overflow: auto; }
  table { border-collapse: collapse; width: 100%; font-size: var(--t-13); }
  th { position: sticky; top: 0; z-index: 1; background: var(--paper); text-align: left; font-weight: 600; padding: 6px 12px 6px 0; border-bottom: 1px solid var(--rule); white-space: nowrap; vertical-align: top; }
  .sort { display: block; min-height: 24px; margin-bottom: 4px; padding: 0; background: none; border: 0; font: inherit; color: inherit; cursor: pointer; text-align: inherit; }
  th.num .sort { margin-left: auto; }
  tbody tr:hover { background: color-mix(in srgb, var(--signal) 6%, transparent); }
  td { padding: 3px 12px 3px 0; border-bottom: 1px solid color-mix(in srgb, var(--rule) 60%, transparent); font-family: var(--mono); overflow-wrap: anywhere; }
  td:first-child { min-width: 200px; }
  .first-cell { display: flex; align-items: center; gap: 6px; }
  .row-tools { display: inline-flex; gap: 2px; opacity: 0; flex: none; margin-left: auto; }
  tr:hover .row-tools, tr:focus-within .row-tools { opacity: 1; }
  .tool { min-height: 22px; padding: 0 5px; background: none; border: 1px solid transparent; border-radius: var(--radius); font: 400 var(--t-12) / 1 var(--sans); color: var(--ink-2); cursor: pointer; }
  .tool:hover { border-color: var(--rule); color: var(--ink); }
  .missing { color: var(--ink-2); font-style: italic; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .has-detections { color: var(--signal); font-weight: 600; }
  .time { white-space: nowrap; }
  .value { min-height: 24px; padding: 0; text-align: left; background: none; border: 0; color: var(--signal); font: 400 var(--t-13) / 1.4 var(--mono); cursor: pointer; overflow-wrap: anywhere; }
  .value:disabled { cursor: default; }
  .more { padding: 8px 0; text-align: center; }
  .stale { opacity: 0.5; }
  @media (hover: none) {
    .row-tools { opacity: 1; }
  }
</style>
