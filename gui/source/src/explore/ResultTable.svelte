<script lang="ts">
  import type { Db } from '../engine/db';
  import type { Manifest } from '../engine/manifest';
  import { levelInk } from '../engine/levels';
  import { isSuperseded } from '../engine/queries';
  import type { Field, Schema } from '../engine/schema';
  import { holdStop, run, runAgain, stopAll } from '../state/run.svelte';
  import { view } from '../state/view.svelte';
  import { appendTerm } from '../search/edit';
  import { copyText } from '../ui/clipboard';
  import { download } from '../ui/download';
  import { formatCount, isoTime, levelName } from '../ui/format';
  import Placeholder from '../ui/Placeholder.svelte';
  import { typing } from '../ui/keys';
  import { onDestroy, onMount, tick, untrack } from 'svelte';
  import { pageTopLayer } from '../ui/layers';
  import { ui } from '../ui/ui.svelte';
  import { columnState, withoutColumn } from '../search/filters';
  import ColumnMenu from '../ui/ColumnMenu.svelte';
  import { asciiLower } from '../engine/sql';
  import { clampWidth } from '../state/hash';
  import { familyColumns, familyLabel, familyOf, familyProbeSql, moveColumn, placeColumn, toggleColumn } from './columns';
  import { csvExport, ExportTooLarge, jsonExport, limitNote, prepareExport } from './export';
  import ColumnValues from './ColumnValues.svelte';
  import { applyFilter } from './header';
  import ResultHeader from './ResultHeader.svelte';
  import { CELL_MAX_CHARS, centerScroll, columnTracks, COUNT_ONLY_SQL, COUNT_SQL, ensureVisible, type ExploreCounts, geometry, HEAD, HEIGHT_CAP, idsSql, nextPage, PAGE, pageSql, type PageRow, positionSql, resolveSort, ROW, tableMinWidth, wheelDelta, wheelPosition, widthOf } from './table';

  let { db, exportDb, schema, manifest, detected: bootDetected = null, index, where, whereFor, columns, slow }: {
    db: Db;
    /** Outlives the view, so an export finishes and downloads after the person moves to another view; Stop still ends it. */
    exportDb: Db;
    schema: Schema;
    manifest: Manifest;
    detected?: number | null;
    index?: ExploreCounts;
    where: string;
    /** The filters with another search in place of the committed one. */
    whereFor: (q: string) => string;
    columns: Field[];
    /** Said in place of "Searching" when the search is known to take long. */
    slow: string | null;
  } = $props();

  const CACHED_PAGES = 40;

  let scroller = $state<HTMLDivElement>();
  let height = $state(0);
  let scrollTop = $state(0);
  let total = $state(0);
  let detected = $state(0);
  // The result list on screen; 0 until the first one is built.
  let current = $state(0);
  let busy = $state(true);
  // The Stop beside the count stands for the page's while it shows.
  $effect(() => {
    if (busy) return holdStop();
  });
  let failure = $state<string | null>(null);
  let pages = $state.raw(new Map<string, PageRow[]>());
  let active = $state(0);
  let follow = $state(false);
  let exporting = $state<{ done: number; total: number } | null>(null);
  let exportNote = $state<string | null>(null);
  let menuOpen = $state(false);
  // The column whose filter and sort menu is open, and the funnel it opened from. Raw: the field is compared
  // by identity with the shown columns and the sort, and a deep proxy of it would equal neither.
  let columnMenu = $state.raw<{ field: Field; anchor: HTMLElement } | null>(null);
  let cellMenu = $state<{ x: number; y: number; field: Field | null; value: string | null } | null>(null);
  let cellProblem = $state<string | null>(null);
  let narrow = $state(false);
  let menu = $state<HTMLDetailsElement>();
  let cellMenuEl = $state<HTMLElement>();
  let cancelButton = $state<HTMLButtonElement>();
  let csvButton = $state<HTMLButtonElement>();
  let jsonButton = $state<HTMLButtonElement>();

  onMount(() => {
    const query = window.matchMedia('(max-width: 720px)');
    narrow = query.matches;
    const sync = () => (narrow = query.matches);
    query.addEventListener('change', sync);
    return () => query.removeEventListener('change', sync);
  });

  // Register prev/next stepper for DetailDrawer while Explore is mounted.
  $effect(() => {
    const count = total;
    const at = active;
    if (count > 0) {
      ui.stepper = {
        canPrev: at > 0,
        canNext: at < count - 1,
        prev: () => moveTo(active - 1),
        next: () => moveTo(active + 1),
      };
    } else {
      ui.stepper = null;
    }
  });

  onDestroy(() => {
    ui.stepper = null;
  });

  function openCellMenu(event: MouseEvent, field: Field | null, value: string | null): void {
    if (field === null && value === null) return;
    event.preventDefault();
    event.stopPropagation();
    const x = Math.min(Math.max(8, event.clientX), Math.max(8, window.innerWidth - 200));
    const y = Math.min(Math.max(8, event.clientY), Math.max(8, window.innerHeight - 160));
    cellMenu = { x, y, field, value };
  }

  $effect(() => {
    if (!cellMenu) return;
    const outside = (event: PointerEvent) => {
      if (!cellMenuEl?.contains(event.target as Node)) cellMenu = null;
    };
    const onEscape = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      event.preventDefault();
      event.stopPropagation();
      cellMenu = null;
    };
    window.addEventListener('pointerdown', outside, true);
    window.addEventListener('keydown', onEscape, true);
    return () => {
      window.removeEventListener('pointerdown', outside, true);
      window.removeEventListener('keydown', onEscape, true);
    };
  });

  function toggleFields(): void {
    if (narrow) ui.fieldsOpen = !ui.fieldsOpen;
    else ui.fieldsCollapsed = !ui.fieldsCollapsed;
  }

  // The menu is a light dismiss: it never stays open beside the sheet or the drawer.
  function closeMenu(): void {
    if (menu) menu.open = false;
    menuOpen = false;
  }

  $effect(() => {
    if (menuOpen && (view.uid !== null || ui.fieldsOpen)) closeMenu();
  });

  function closeColumnMenu(): void {
    const opened = columnMenu;
    columnMenu = null;
    // Focus goes back to the funnel only from inside the menu; a press elsewhere keeps its own target.
    const at = document.activeElement;
    if (opened && (!at || at === document.body || at.closest('[data-column-menu]'))) {
      void tick().then(() => document.querySelector<HTMLElement>(`[data-column-funnel="${CSS.escape(opened.field.key)}"]`)?.focus());
    }
  }

  // An event opening or changing beside the table, or the Fields sheet opening, takes the menu with it; a menu
  // opened beside an event already open stays.
  $effect(() => {
    void view.uid;
    void ui.fieldsOpen;
    untrack(() => (columnMenu = null));
  });

  // So does its column going away.
  $effect(() => {
    if (!columnMenu) return;
    const key = columnMenu.field.key;
    if (!columns.some((field) => field.key === key)) columnMenu = null;
  });

  function columnNames(): string[] {
    return view.cols ?? columns.map((field) => field.name);
  }

  function moveField(field: Field, delta: -1 | 1): void {
    view.cols = moveColumn(columnNames(), field.name, delta);
  }

  function placeField(field: Field, gap: number): void {
    view.cols = placeColumn(columnNames(), field.name, gap);
  }

  /** Keeps a column's width in the link, or forgets it with null; the shown columns become the user's own list. */
  function keepWidth(field: Field, width: number | null): void {
    const names = columnNames();
    const next = Object.fromEntries(Object.entries(view.widths).filter(([name]) => asciiLower(name) !== field.key));
    if (width !== null) next[names.find((name) => asciiLower(name) === field.key) ?? field.name] = clampWidth(width);
    if (view.cols === null) view.cols = names;
    view.widths = next;
  }

  function resize(field: Field, width: number | null, phase: 'live' | 'done' | 'cancel'): void {
    if (phase === 'live' && width !== null) {
      liveWidth = { key: field.key, width: clampWidth(width) };
      return;
    }
    liveWidth = null;
    if (phase === 'done') keepWidth(field, width);
  }

  function hideField(field: Field): void {
    if (sortKey === field) view.sort = null;
    view.cols = toggleColumn(columnNames(), field.name);
  }

  /** What a column's values are counted under: every filter but the column's own, so several can be picked. */
  function valuesWhere(field: Field): string {
    return columnState(view.q, field.name).kind === 'invalid' ? 'FALSE' : whereFor(withoutColumn(view.q, field.name));
  }

  function applyColumn(field: Field, filter: Parameters<typeof applyFilter>[2]): string | null {
    const result = applyFilter(view.q, field.name, filter, schema);
    if ('problem' in result) return result.problem;
    view.q = result.query;
    return null;
  }

  $effect(() => {
    if (!menuOpen) return;
    // An outside touch lands wherever the person tapped, so focus is not pulled back to the summary.
    const outside = (event: PointerEvent) => {
      if (!menu?.contains(event.target as Node)) closeMenu();
    };
    window.addEventListener('pointerdown', outside, true);
    return () => window.removeEventListener('pointerdown', outside, true);
  });
  // The key of the one page request in flight; its end lets the next page go.
  let inflight = $state<string | null>(null);
  // Plain counters: tickets for the newest request, never read by the template.
  let build = 0;
  let cancel = false;
  // Pages that errored: cleared when the set of visible pages changes (one retry each) and on every rebuild.
  const failed = new Set<string>();
  // Pages a Stop cancelled: cleared only by a rebuild, which Run again triggers, so nothing re-requests after a stop.
  const stoppedPages = new Set<string>();
  // Whether the error on screen came from a page rather than a rebuild; a loaded page clears only its own kind.
  let pageFailure = false;
  // Unrounded wheel position, kept so 1 px trackpad deltas past the height cap are not rounded away.
  let wheelAt: number | null = null;

  const sortKey = $derived(resolveSort(view.sort, schema));
  const viewport = $derived(Math.max(0, height - HEAD));
  const slice = $derived(geometry(total, viewport, scrollTop));
  const positions = $derived(Array.from({ length: slice.count }, (_, i) => slice.first + i));
  const signature = $derived(columns.map((field) => field.key).join('\u0000'));
  // A width being dragged: only the grid's tracks change while it moves, and the link once it is let go.
  let liveWidth = $state<{ key: string; width: number } | null>(null);
  const template = $derived(columnTracks(columns, view.widths, liveWidth));
  const minWidth = $derived(tableMinWidth(columns, view.widths, liveWidth));

  function message(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
  }

  function pageKey(page: number): string {
    return `${current}\u0001${signature}\u0001${page}`;
  }

  function rowAt(position: number): PageRow | undefined {
    return pages.get(pageKey(Math.floor(position / PAGE)))?.[position % PAGE];
  }

  // Rebuild the result list whenever the filters or the order change.
  $effect(() => {
    void run.generation;
    // A new list is a new question; a stop belongs to the list it cancelled.
    run.stopped = false;
    const sql = idsSql(where, view.desc, sortKey, index);
    const mine = ++build;
    busy = true;
    failure = null;
    pageFailure = false;
    // The previous list's page and family probe are moot now, and would hold the one connection ahead of this list.
    db.cancel('page');
    db.cancel('family');
    void (async () => {
      try {
        await db.exec(sql, { lane: 'results' });
        let nextTotal: number;
        let nextDetected: number;
        if (where === 'TRUE' && bootDetected !== null) {
          nextTotal = manifest.totals.events;
          nextDetected = bootDetected;
        } else if (view.d || manifest.totals.hits === 0) {
          const [counts] = await db.rows<{ n: number }>(COUNT_ONLY_SQL, { cache: false, lane: 'results' });
          nextTotal = counts.n;
          nextDetected = view.d ? counts.n : 0;
        } else {
          const [counts] = await db.rows<{ n: number; d: number }>(COUNT_SQL, { cache: false, lane: 'results' });
          nextTotal = counts.n;
          nextDetected = counts.d;
        }
        if (mine !== build) return;
        failed.clear();
        stoppedPages.clear();
        pages = new Map();
        total = nextTotal;
        detected = nextDetected;
        active = 0;
        follow = false;
        scrollTop = 0;
        if (scroller) scroller.scrollTop = 0;
        current = mine;
        busy = false;
      } catch (error) {
        if (mine !== build) return;
        // Rows and counts of the previous filter must not stay on screen under the new one.
        failed.clear();
        stoppedPages.clear();
        pages = new Map();
        total = 0;
        detected = 0;
        active = 0;
        follow = false;
        current = mine;
        failure = isSuperseded(error) ? null : message(error);
        pageFailure = false;
        busy = false;
      }
    })();
  });

  // The one kind of event the results hold, read from the search or, failing that, asked of a small result list.
  const FAMILY_PROBE_LIMIT = 200_000;
  const named = $derived(familyOf(view.q, manifest.families));
  let probed = $state<Manifest['families'][number] | null>(null);
  const family = $derived(named ?? probed);
  const familySet = $derived(family ? familyColumns(family, schema) : []);
  const familyShown = $derived(familySet.length === columns.length && familySet.every((field, i) => columns[i] === field));

    // A failed page is asked for again when the visible pages change, once per change; scrolling within them does not retry.
  const visiblePages = $derived(slice.count === 0 ? '' : `${Math.floor(slice.first / PAGE)}-${Math.floor((slice.first + slice.count - 1) / PAGE)}`);
  $effect(() => {
    void visiblePages;
    failed.clear();
  });

  // Load the pages the visible rows fall in, one request at a time: the
  // scheduler runs queries in order, so a fast scroll that asked for every
  // page it passed would keep the rows it stops on waiting behind them all.
  // A page requested while a newer list is being built would read that list,
  // so none is requested until it is ready.
  $effect(() => {
    if (inflight !== null || current === 0 || current !== build || total === 0) return;
    const page = nextPage(slice, (p) => pages.has(pageKey(p)) || failed.has(pageKey(p)) || stoppedPages.has(pageKey(p)));
    if (page === null) return;
    const fields = columns;
    const mine = current;
    const key = pageKey(page);
    inflight = key;
    const done = () => {
      if (inflight === key) inflight = null;
    };
    db.rows<PageRow>(pageSql(fields, page * PAGE, (page + 1) * PAGE, 'view_ids', false, CELL_MAX_CHARS), { cache: false, lane: 'page' }).then(
      (rows) => {
        if (mine === build && mine === current) {
          const next = new Map(pages);
          next.set(key, rows);
          for (const old of next.keys()) {
            if (next.size <= CACHED_PAGES) break;
            next.delete(old);
          }
          pages = next;
          if (pageFailure) {
            failure = null;
            pageFailure = false;
          }
        }
        done();
      },
      (error: unknown) => {
        if (mine === build) {
          // A step waiting for that page cannot land.
          follow = false;
          if (isSuperseded(error)) {
            stoppedPages.add(key);
          } else {
            failed.add(key);
            failure = message(error);
            pageFailure = true;
          }
        }
        done();
      },
    );
  });

  // An event asked for from its drawer: once the list it belongs in is built, it becomes the active row, centred.
  let locateNote = $state<string | null>(null);
  $effect(() => {
    const uid = ui.locate;
    if (uid === null || busy || current === 0 || current !== build) return;
    const mine = current;
    locateNote = null;
    db.rows<{ _zl_pos: number }>(positionSql(uid), { cache: false, lane: 'locate' }).then(
      ([row]) => {
        if (mine !== current) return;
        ui.locate = null;
        if (!row) {
          locateNote = 'That event is not in this list.';
          return;
        }
        active = row._zl_pos;
        const top = centerScroll(row._zl_pos, total, viewport);
        if (scroller) scroller.scrollTop = top;
        scrollTop = top;
      },
      () => {
        if (mine === current) ui.locate = null;
      },
    );
  });

  // Asked after the first page, on its own lane, and only of lists small enough that it costs little.
  $effect(() => {
    probed = null;
    const sql = familyProbeSql(schema);
    if (sql === null || busy || named !== null || current === 0 || current !== build || total === 0 || total > FAMILY_PROBE_LIMIT) return;
    const mine = current;
    db.rows<{ c: string | null; i: string | null }>(sql, { cache: false, lane: 'family' }).then(
      (rows) => {
        if (mine !== current || rows.length !== 1) return;
        probed = manifest.families.find((f) => f.channel === rows[0].c && f.eventid === rows[0].i) ?? null;
      },
      // The offer is a convenience: a probe that fails or is stopped offers nothing.
      () => {},
    );
  });

    // Past the height cap one wheel notch would jump thousands of rows, so the scroll is stepped by rows.
  $effect(() => {
    const target = scroller;
    if (!target) return;
    const onwheel = (event: WheelEvent) => {
      if (event.ctrlKey || total * ROW <= HEIGHT_CAP) return;
      event.preventDefault();
      target.scrollLeft += event.deltaX;
      wheelAt = wheelPosition(wheelAt, target.scrollTop, wheelDelta(event, viewport), total, viewport);
      target.scrollTop = Math.round(wheelAt);
    };
    target.addEventListener('wheel', onwheel, { passive: false });
    return () => target.removeEventListener('wheel', onwheel);
  });

  // With the event view open, j and k carry it along to the next event once its row has loaded.
  $effect(() => {
    if (!follow) return;
    const row = rowAt(active);
    if (row) {
      follow = false;
      view.uid = row._zl_uid;
    }
  });

  function moveTo(position: number): void {
    if (!total) return;
    active = Math.min(total - 1, Math.max(0, position));
    const next = ensureVisible(active, scrollTop, total, viewport);
    if (next !== scrollTop && scroller) {
      scroller.scrollTop = next;
      scrollTop = next;
    }
    if (view.uid !== null) follow = true;
  }

  function open(position: number): void {
    active = position;
    const row = rowAt(position);
    if (row) view.uid = row._zl_uid;
    // A row whose page is still loading opens as soon as it arrives, instead of the key press vanishing.
    else follow = true;
  }

  // The menu is a layer of its own: Escape closes it and nothing beneath it.
  function onmenukey(event: KeyboardEvent): void {
    if (event.key !== 'Escape' || event.defaultPrevented || pageTopLayer() !== 'menu') return;
    // The toggle event that feeds menuOpen is asynchronous, so a quick Escape would find it still false.
    closeMenu();
    menu?.querySelector('summary')?.focus();
    event.preventDefault();
  }

  function onwindowkey(event: KeyboardEvent): void {
    if (event.metaKey || event.ctrlKey || event.altKey || typing(event)) return;
    if ((event.target as Element | null)?.closest?.('dialog')) return;
    if (event.key !== 'j' && event.key !== 'k') return;
    if ((event.target as Element | null)?.closest?.('[data-column-menu]')) return;
    // The row mark shows and Enter opens a row only while the grid has focus, and the grid sits past
    // one button per field. The open event keeps its focus, so stepping is read out where the person is.
    const at = document.activeElement;
    if (scroller && at !== scroller && !at?.closest('[aria-label="Event details"]')) scroller.focus({ preventScroll: true });
    moveTo(event.key === 'j' ? active + 1 : active - 1);
    event.preventDefault();
  }

  function ongridkey(event: KeyboardEvent): void {
    // Keys from the header's sort button keep their own meaning.
    if (event.target !== scroller) return;
    const step = Math.max(1, Math.floor(viewport / ROW) - 1);
    if (event.key === 'ArrowDown') moveTo(active + 1);
    else if (event.key === 'ArrowUp') moveTo(active - 1);
    else if (event.key === 'PageDown') moveTo(active + step);
    else if (event.key === 'PageUp') moveTo(active - step);
    else if (event.key === 'Home') moveTo(0);
    else if (event.key === 'End') moveTo(total - 1);
    else if (event.key === 'Enter') open(active);
    else return;
    event.preventDefault();
    event.stopPropagation();
  }

  async function runExport(kind: 'csv' | 'json'): Promise<void> {
    if (exporting) return;
    const refusedBefore = limitNote(kind, total);
    if (refusedBefore) {
      exportNote = refusedBefore;
      return;
    }
    // Set before the first await, so a second click cannot start another export.
    exporting = { done: 0, total: 0 };
    exportNote = null;
    cancel = false;
    let prepared = false;
    // The button or menu item just used is replaced by "Cancel export"; keep the keyboard on the page.
    await tick();
    cancelButton?.focus();
    try {
      prepared = true;
      const count = await prepareExport(exportDb);
      const refused = limitNote(kind, count);
      if (refused) {
        exportNote = refused;
        return;
      }
      exporting = { done: 0, total: count };
      const progress = (done: number) => (exporting = { done, total: count });
      const parts =
        kind === 'csv'
          ? await csvExport(exportDb, columns, count, progress, () => cancel)
          : await jsonExport(exportDb, schema.fields, manifest, count, progress, () => cancel);
      if (parts === null) exportNote = 'Export cancelled.';
      else if (kind === 'csv') download('zircolite-events.csv', parts, 'text/csv;charset=utf-8');
      else download('zircolite-events.ndjson', parts, 'application/x-ndjson');
    } catch (error) {
      if (isSuperseded(error)) exportNote = 'Export stopped.';
      else exportNote = error instanceof ExportTooLarge ? error.message : `The export failed: ${message(error)}`;
    } finally {
      if (prepared) await exportDb.exec('DROP TABLE IF EXISTS export_ids').catch(() => {});
      exporting = null;
      await tick();
      const active = document.activeElement;
      // Only restore focus that the export itself dropped; the person may have moved on.
      if (!active || active === document.body) {
        const narrowScreen = window.matchMedia('(max-width: 720px)').matches;
        const target = narrowScreen ? menu?.querySelector('summary') : kind === 'csv' ? csvButton : jsonButton;
        (target as HTMLElement | null | undefined)?.focus();
      }
    }
  }
</script>

<svelte:window onkeydown={(event) => { onmenukey(event); onwindowkey(event); }} />

<div class="table" class:drawer-open={view.uid !== null}>
  <div class="bar">
    <button type="button" id="fields-toggle" class="fields-toggle" aria-expanded={narrow ? ui.fieldsOpen : !ui.fieldsCollapsed} aria-controls="field-sidebar" onclick={toggleFields}>Fields</button>
    {#if run.stopped && !busy}
      <p class="note stopped" role="status">The search was stopped. <button type="button" onclick={runAgain}>Run again</button></p>
    {:else}
      <output id="result-count" data-count={busy ? '' : total} data-detected={busy ? '' : detected} data-build={current} data-busy={busy} aria-live="polite">
        {#if busy && slow}<span class="slow">{slow}</span>{:else if busy}Searching{:else}{formatCount(total)} {total === 1 ? 'event' : 'events'}{#if detected}, {formatCount(detected)} with detections{/if}{/if}
      </output>
    {/if}
    {#if busy}<button type="button" onclick={() => stopAll(db)}>Stop</button>{/if}
    <button type="button" class="toggle" aria-pressed={view.d} onclick={() => (view.d = !view.d)}>Detections only</button>
    {#if family && familySet.length > 0 && !familyShown}
      <button type="button" onclick={() => (view.cols = familySet.map((field) => field.name))} title={familySet.map((field) => field.name).join(', ')}>Columns for {familyLabel(family)}</button>
    {/if}
    {#if view.cols !== null}
      <button type="button" onclick={() => { view.cols = null; view.widths = {}; }}>Default columns</button>
    {/if}
    <span class="grow"></span>
    {#if exporting}
      <span class="progress" aria-live="polite">Exporting {formatCount(exporting.done)} of {formatCount(exporting.total)}</span>
      <button type="button" bind:this={cancelButton} onclick={() => (cancel = true)}>Cancel export</button>
    {:else}
      <span class="exports">
        <button type="button" bind:this={csvButton} disabled={busy || total === 0} onclick={() => runExport('csv')}
          title="The shown columns, one row per event. A cell starting with = + - @, a tab or a carriage return gets a leading ' so spreadsheets read it as text; a plain number in a numeric column stays as it is.">Export CSV</button>
        <button type="button" bind:this={jsonButton} disabled={busy || total === 0} onclick={() => runExport('json')}
          title="Every field of every event, one JSON object per line, for up to 100,000 events.">Export JSON</button>
      </span>
      <details class="export-menu" bind:open={menuOpen} bind:this={menu} onfocusout={(event) => { if (event.relatedTarget && !menu?.contains(event.relatedTarget as Node)) closeMenu(); }}>
        <summary>Export</summary>
        <div class="menu">
          <button type="button" disabled={busy || total === 0} onclick={() => { menuOpen = false; runExport('csv'); }}>CSV, the shown columns</button>
          <button type="button" disabled={busy || total === 0} onclick={() => { menuOpen = false; runExport('json'); }}>JSON, every field</button>
        </div>
      </details>
    {/if}
  </div>
  {#if exportNote}<p class="note" role="status">{exportNote}</p>{/if}
  {#if failure}<p class="note failure" role="alert">The results could not be read: {failure}. Change the search, or reload the page if this repeats.</p>{/if}
  {#if cellProblem}<p class="note failure" role="alert">{cellProblem}</p>{/if}
  {#if locateNote}<p class="note" role="status">{locateNote}</p>{/if}

  <div
    id="result-grid"
    class="scroller"
    bind:this={scroller}
    bind:clientHeight={height}
    onscroll={() => {
      scrollTop = scroller?.scrollTop ?? 0;
      if (columnMenu) columnMenu = null;
      if (cellMenu) cellMenu = null;
    }}
    role="grid"
    tabindex="0"
    aria-label="Events"
    aria-rowcount={total + 1}
    aria-colcount={columns.length + 2}
    aria-busy={busy}
    aria-activedescendant={total > 0 && active >= slice.first && active < slice.first + slice.count ? `row-${active}` : undefined}
    onkeydown={ongridkey}
    style:--cols={template}
  >
    <ResultHeader {columns} {schema} {sortKey} {minWidth} menuFor={columnMenu?.field.key ?? null} onresize={resize} onplace={placeField}
      onmenu={(field, anchor) => (columnMenu = columnMenu?.field === field ? null : { field, anchor })} onproblem={(problem) => (cellProblem = problem)} />
    <div class="rows-space" style:height={`${slice.height}px`} style:min-width={`${minWidth}px`}>
      <div class="rows" style:transform={`translateY(${slice.top}px)`}>
        {#each positions as position (position)}
          {@const row = rowAt(position)}
          <!-- Rows are reached from the keyboard through the grid: arrow keys, j and k, then Enter. -->
          <!-- svelte-ignore a11y_click_events_have_key_events -->
          <!-- Rows are the grid's aria-activedescendant targets: a tabindex would let a click focus a row, and the grid's keys would stop reaching it. -->
          <!-- svelte-ignore a11y_interactive_supports_focus -->
          <div
            id={`row-${position}`}
            class="row"
            class:active={position === active}
            class:selected={row !== undefined && row._zl_uid === view.uid}
            role="row"
            aria-rowindex={position + 2}
            aria-selected={row !== undefined && row._zl_uid === view.uid}
            onclick={() => open(position)}
          >
            {#if row}
              <div role="gridcell" class="time" oncontextmenu={(event) => openCellMenu(event, null, row._zl_t === null ? null : isoTime(row._zl_t))}>{isoTime(row._zl_t) || 'no time'}</div>
              <div role="gridcell" class="level" oncontextmenu={(event) => openCellMenu(event, null, levelName(row._zl_lvl))}>
                {#if row._zl_lvl !== null}<i style:background={levelInk(row._zl_lvl)}></i>{levelName(row._zl_lvl)}{/if}
              </div>
              {#each columns as field, i (field.key)}
                {@const cellVal = row[`_zl_v${i}`]}
                <div role="gridcell" class:num={field.type !== 'VARCHAR'} class:null-cell={cellVal === null} class:empty-cell={cellVal === ''}
                  title={cellVal ?? ''} oncontextmenu={(event) => openCellMenu(event, field, cellVal)}>{cellVal ?? ''}</div>
              {/each}
            {:else}
              <div role="gridcell" class="loading">Loading</div>
            {/if}
          </div>
        {/each}
      </div>
    </div>
    {#if busy && total === 0 && !failure}
      <div class="empty waiting" style:top={`${HEAD + 12}px`}><Placeholder label="Searching the events" lines={6} /></div>
    {/if}
    {#if !busy && total === 0 && !failure}
      <p class="empty" style:top={`${HEAD + 24}px`}>No events match. Remove a filter or change the search.</p>
    {/if}
  </div>
  {#if columnMenu}
    {@const field = columnMenu.field}
    {@const at = columns.indexOf(field)}
    {#key field.key}
      <ColumnMenu title={field.name} numeric={field.type !== 'VARCHAR'} anchor={columnMenu.anchor} current={columnState(view.q, field.name)}
        sort={sortKey === field ? (view.desc ? 'descending' : 'ascending') : null}
        onsort={(desc) => { view.sort = field.name; view.desc = desc; }}
        onapply={(filter) => applyColumn(field, filter)} onclose={closeColumnMenu}>
        {#snippet values(apply: (filter: Parameters<typeof applyFilter>[2]) => void)}
          <ColumnValues {db} {field} where={valuesWhere(field)} current={columnState(view.q, field.name)} onapply={apply} />
        {/snippet}
        {#snippet column()}
          <button type="button" disabled={at <= 0} onclick={() => moveField(field, -1)}>Move left</button>
          <button type="button" disabled={at < 0 || at >= columns.length - 1} onclick={() => moveField(field, 1)}>Move right</button>
          <button type="button" onclick={() => { hideField(field); closeColumnMenu(); }}>Hide column</button>
          {#if widthOf(view.widths, field) !== null}<button type="button" onclick={() => keepWidth(field, null)}>Reset width</button>{/if}
        {/snippet}
      </ColumnMenu>
    {/key}
  {/if}
  {#if cellMenu}
    <div class="cell-menu" role="menu" aria-label="Cell actions" data-cell-menu bind:this={cellMenuEl}
      style:left={`${cellMenu.x}px`} style:top={`${cellMenu.y}px`}>
      {#if cellMenu.value !== null}
        <button type="button" role="menuitem" onclick={() => { const v = cellMenu?.value ?? ''; cellMenu = null; void copyText(v); }}>Copy value</button>
      {/if}
      {#if cellMenu.field}
        {@const f = cellMenu.field}
        {@const v = cellMenu.value}
        {#if v === null}
          <button type="button" role="menuitem" onclick={() => { cellProblem = applyColumn(f, { op: 'present', negate: true }); cellMenu = null; }}>Filter missing</button>
          <button type="button" role="menuitem" onclick={() => { cellProblem = applyColumn(f, { op: 'present', negate: false }); cellMenu = null; }}>Filter present</button>
        {:else}
          <button type="button" role="menuitem" onclick={() => { view.q = appendTerm(view.q, f.name, v, false); cellMenu = null; }}>Filter for</button>
          <button type="button" role="menuitem" onclick={() => { view.q = appendTerm(view.q, f.name, v, true); cellMenu = null; }}>Filter out</button>
        {/if}
        <button type="button" role="menuitem" onclick={() => { hideField(f); cellMenu = null; }}>Hide column</button>
      {/if}
    </div>
  {/if}
</div>

<style>
  .table { display: flex; flex-direction: column; min-height: 0; height: 100%; }
  .bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; padding: 8px 16px; border-bottom: 1px solid var(--rule); }
  .bar button { background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 3px 10px; min-height: 24px; cursor: pointer; }
  .bar button:disabled { opacity: 0.5; cursor: default; }
  .toggle[aria-pressed='true'] { border-color: var(--signal); color: var(--signal); }
  .fields-toggle { display: inline-block; }
  .fields-toggle[aria-expanded='true'] { border-color: var(--signal); color: var(--signal); }
  output { font-weight: 600; }
  .slow { font-weight: 400; color: var(--ink-2); }
  .grow { flex: 1; }
  .progress { font-size: var(--t-13); color: var(--ink-2); }
  .stopped { margin: 0; }
  .note { margin: 6px 16px; font-size: var(--t-13); color: var(--ink-2); }
  .failure { color: var(--danger); }
  .scroller { position: relative; flex: 1; min-height: 0; overflow: auto; outline-offset: -2px; }
  /* One --cols on the grid sizes every row, so dragging a width rewrites one style, not one per row. */
  .row { display: grid; grid-template-columns: var(--cols); height: 28px; align-items: center; border-bottom: 1px solid color-mix(in srgb, var(--rule) 55%, transparent); cursor: pointer; }
  .row > div { padding: 0 10px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font: 400 var(--t-13) / 28px var(--mono); }
  .row .num { text-align: right; }
  .row:hover { background: color-mix(in srgb, var(--signal) 6%, transparent); }
  .row.selected { background: color-mix(in srgb, var(--signal) 15%, transparent); }
  .scroller:focus-visible .row.active, .table.drawer-open .row.active { box-shadow: inset 2px 0 0 var(--signal); }
  .null-cell::after { content: '—'; color: var(--ink-2); opacity: 0.4; }
  .empty-cell::after { content: 'empty'; color: var(--ink-2); font-style: italic; font-family: var(--sans); font-size: var(--t-12); opacity: 0.75; }
  .cell-menu { position: fixed; z-index: 50; display: grid; gap: 2px; min-width: 150px; padding: 4px; background: var(--panel); border: 1px solid var(--rule); border-radius: var(--radius); box-shadow: 0 6px 24px rgb(0 0 0 / 0.18); }
  .cell-menu button { text-align: left; background: none; border: 0; border-radius: var(--radius); padding: 4px 10px; font-size: var(--t-13); cursor: pointer; }
  .cell-menu button:hover { background: color-mix(in srgb, var(--signal) 12%, transparent); }
  .rows-space { position: relative; }
  .rows { position: absolute; inset: 0 0 auto 0; transition: opacity var(--motion); }
  /* Rows of the previous filter stay until the new list is ready. */
  .scroller[aria-busy='true'] .rows { opacity: 0.5; }
  .time { color: var(--ink-2); }
  .row > .level { display: flex; align-items: center; gap: 6px; font-family: var(--sans); }
  .level i { display: inline-block; width: 8px; height: 8px; border-radius: 1px; }
  .loading { color: var(--ink-2); }
  .empty { position: absolute; left: 16px; margin: 0; color: var(--ink-2); }
  .waiting { right: 16px; max-width: 720px; }
  .exports { display: inline-flex; gap: 8px; }
  .export-menu { display: none; position: relative; }
  .export-menu summary { min-height: 28px; padding: 3px 10px; border: 1px solid var(--rule); border-radius: var(--radius); cursor: pointer; list-style: none; }
  .export-menu .menu { position: absolute; right: 0; top: 100%; z-index: 10; display: grid; gap: 4px; margin-top: 4px; padding: 6px; background: var(--panel); border: 1px solid var(--rule); border-radius: var(--radius); white-space: nowrap; }
  @media (max-width: 720px) {
    .exports { display: none; }
    .export-menu { display: inline-block; }
  }
</style>
