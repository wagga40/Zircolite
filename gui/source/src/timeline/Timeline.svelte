<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import type { Db } from '../engine/db';
  import { hasExploreTable, type Manifest } from '../engine/manifest';
  import { LEVELS, levelInk, levelVar } from '../engine/levels';
  import { isSuperseded } from '../engine/queries';
  import type { Schema } from '../engine/schema';
  import { applyFilter } from '../explore/header';
  import { timelessCount } from '../explore/histogram';
  import { indexCovers } from '../explore/table';
  import { appendRaw } from '../search/edit';
  import { columnState } from '../search/filters';
  import { TIME_LIMIT } from '../state/hash';
  import type { QueryState } from '../state/query.svelte';
  import { run, runAgain } from '../state/run.svelte';
  import { view } from '../state/view.svelte';
  import { drag } from '../ui/drag';
  import { formatCount, isoTime, levelName } from '../ui/format';
  import Placeholder from '../ui/Placeholder.svelte';
  import { pageTopLayer } from '../ui/layers';
  import { ownScope } from '../ui/scope';
  import {
    bucketMs, clamp, extentSql, formatSpanDuration, formatTick, height, hit, LANE_GAP, LANE_H, laneLabel, lanes, type Mark, marksSql, MIN_SPAN, padLeft,
    PAD_R, PAD_T, pan, type Placed, place, showFilter, type Span, ticks, timelessSql, zoomAt,
  } from './timeline';

  let { db: page, schema, manifest, query }: { db: Db; schema: Schema; manifest: Manifest; query: QueryState } = $props();
  // The view's scope lives as long as the view, on the page's one Db.
  // svelte-ignore state_referenced_locally
  const db = ownScope(page, 'timeline');

  const allLanes = $derived(lanes(manifest.tactics));
  const exploreAvailable = $derived(hasExploreTable(manifest));
  const fromExplore = $derived(exploreAvailable && indexCovers(query.compiled.tree, query.onIndex));
  let canvas = $state<HTMLCanvasElement>();
  let width = $state(0);
  let extent = $state<Span | null | undefined>(undefined);
  let span = $state<Span | null>(null);
  let request = $state<{ span: Span; bucket: number } | null>(null);
  let marks = $state.raw<{ rows: Mark[]; from: number; to: number; bucket: number } | null>(null);
  let pinned = $state<Mark | null>(null);
  let pending = $state(true);
  let failure = $state<string | null>(null);
  let stopped = $state(false);
  let hideEmpty = $state(false);
  let mode = $state<'pan' | 'zoom'>('pan');
  let brush = $state<{ x0: number; x1: number } | null>(null);
  let panning = $state(false);
  let hover = $state<{ x: number; y: number; t: number; mark: Placed | null } | null>(null);
  let extentTicket = 0;
  let paint = $state(0);
  let ticket = 0;
  let settle: ReturnType<typeof setTimeout> | undefined;
  let sync: ReturnType<typeof setTimeout> | undefined;
  // The range this view last wrote, so its own write does not move the window back.
  let written: string | null = null;

  const laneList = $derived.by(() => {
    if (!hideEmpty || !marks) return allLanes;
    const populated = new Set(marks.rows.map((m) => m.lane));
    return allLanes.filter((lane) => populated.has(lane));
  });
  const canvasHeight = $derived(height(laneList.length));
  const levelFilterState = $derived(columnState(view.q, 'level', { shortcut: true }));
  const activeLevel = $derived(
    levelFilterState.kind === 'filter' && levelFilterState.filter.op === 'equals' && !levelFilterState.filter.negate
      ? levelFilterState.filter.value.toLowerCase()
      : null,
  );
  const chronological = $derived.by(() => {
    if (!placed.length) return [];
    return [...placed].sort((a, b) => a.first - b.first || a.lane.localeCompare(b.lane) || a.uid - b.uid);
  });

  // Plain caches invalidated when theme/paint or lane geometry changes.
  let cachedPaint = -1;
  let colorCache: {
    sans: string; rule: string; ink: string; ink2: string; signal: string; paper: string; levels: Map<number, string>;
  } | null = null;
  let labelCacheKey = '';
  const labelCache = new Map<string, string>();

  let listing = $state(false);
  const LIST_CAP = 500;
  // The marks in view by lane, for the list that stands in for the canvas on a keyboard or a screen reader.
  const listed = $derived.by(() => {
    const groups = laneList.flatMap((lane) => {
      const inLane = placed.filter((mark) => mark.lane === lane).sort((a, b) => a.first - b.first);
      return inLane.length ? [{ lane, marks: inLane, total: inLane.reduce((sum, mark) => sum + mark.n, 0) }] : [];
    });
    let room = LIST_CAP;
    const shown = groups.map((group) => {
      const marks = group.marks.slice(0, room);
      room -= marks.length;
      return { ...group, marks };
    });
    return { shown, count: placed.length };
  });
  const filtered = $derived(query.whereWithoutTime !== 'TRUE');
  const placed = $derived<Placed[]>(marks && span && width > 0 ? place(marks.rows, marks, span, laneList, width) : []);

  function message(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
  }

  function padded(e: Span): Span {
    const pad = (e.to - e.from) * 0.02;
    return { from: e.from - pad, to: e.to + pad };
  }

  // Hidden while it is counted or when the count fails: a note about another filter would mislead.
  let timeless = $state<number | null>(null);
  let timelessTicket = 0;
  $effect(() => {
    void run.generation;
    const mine = ++timelessTicket;
    if (timelessCount(manifest) === 0 || manifest.totals.hits === 0) {
      timeless = 0;
      return;
    }
    const sql = timelessSql(query.whereWithoutTime, fromExplore);
    timeless = null;
    db.rows<{ n: number }>(sql, { lane: 'timeless' }).then(
      (rows) => {
        if (mine === timelessTicket) timeless = rows[0]?.n ?? 0;
      },
      () => {
        if (mine === timelessTicket) timeless = null;
      },
    );
  });

  // Read again on Run again, so a stop during the first read does not leave the view without a time range.
  $effect(() => {
    void run.generation;
    const mine = ++extentTicket;
    stopped = false;
    db.rows<{ lo: number | null; hi: number | null }>(extentSql(exploreAvailable), { lane: 'extent' }).then(
      (rows) => {
        if (mine !== extentTicket) return;
        const row = rows[0];
        if (!row || row.lo === null || row.hi === null) {
          extent = null;
          return;
        }
        // A single instant still needs a window to draw.
        extent = row.hi > row.lo ? { from: row.lo, to: row.hi } : { from: row.lo - 1_800_000, to: row.hi + 1_800_000 };
      },
      (error: unknown) => {
        if (mine !== extentTicket) return;
        if (!isSuperseded(error)) failure = message(error);
        else if (run.stopped) stopped = true;
      },
    );
  });

  onMount(() => {
    const repaint = () => paint++;
    const observer = new MutationObserver(repaint);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    const scheme = matchMedia('(prefers-color-scheme: dark)');
    scheme.addEventListener('change', repaint);
    return () => {
      observer.disconnect();
      scheme.removeEventListener('change', repaint);
      clearTimeout(settle);
      clearTimeout(sync);
    };
  });

  // Ctrl or ⌘ with the wheel zooms; a bare wheel scrolls the page, so the timeline never traps it.
  $effect(() => {
    const target = canvas;
    if (!target) return;
    const onwheel = (event: WheelEvent) => {
      if (!span || !extent || !(event.ctrlKey || event.metaKey)) return;
      event.preventDefault();
      const rect = target.getBoundingClientRect();
      const step = Math.min(0.25, 0.05 + Math.abs(event.deltaY) / 600);
      commit(zoomAt(span, timeAt(event.clientX - rect.left), event.deltaY > 0 ? 1 + step : 1 / (1 + step), extent));
    };
    target.addEventListener('wheel', onwheel, { passive: false });
    return () => target.removeEventListener('wheel', onwheel);
  });

  // The window follows the page's time range when it changes elsewhere: a chip removed, Back, the strip.
  $effect(() => {
    if (!extent) return;
    const key = view.t ? `${view.t[0]}~${view.t[1]}` : null;
    if (key !== null && key === written) return;
    written = null;
    span = view.t ? { from: view.t[0], to: view.t[1] } : padded(extent);
  });

  // The marks are asked for once the window settles; meanwhile the marks already drawn move with it.
  $effect(() => {
    if (!span || width <= 0) return;
    const next = { span: { ...span }, bucket: bucketMs(span, width - padLeft(width) - PAD_R) };
    clearTimeout(settle);
    settle = setTimeout(() => (request = next), untrack(() => marks) ? 250 : 0);
  });

  $effect(() => {
    void run.generation;
    if (!request) return;
    const where = query.whereWithoutTime;
    const { span: frame, bucket } = request;
    const mine = ++ticket;
    pending = true;
    failure = null;
    stopped = false;
    let sql: string;
    try {
      sql = marksSql(frame, bucket, where, fromExplore);
    } catch (error) {
      pending = false;
      marks = null;
      failure = message(error);
      return;
    }
    db.rows<Mark>(sql, { lane: 'marks' }).then(
      (rows) => {
        if (mine !== ticket) return;
        marks = { rows, from: Math.floor(frame.from), to: Math.ceil(frame.to), bucket };
        // A pinned count belongs to the marks it was read from.
        const kept = untrack(() => pinned);
        if (kept && !rows.some((m) => m.lane === kept.lane && m.uid === kept.uid && m.n === kept.n && m.first === kept.first && m.last === kept.last)) pinned = null;
        pending = false;
      },
      (error: unknown) => {
        if (mine !== ticket) return;
        pending = false;
        // Whatever is drawn belongs to an earlier filter, so it goes.
        marks = null;
        pinned = null;
        if (!isSuperseded(error)) failure = message(error);
        else if (run.stopped) stopped = true;
        else failure = 'the query was interrupted';
      },
    );
  });

  $effect(() => {
    void paint;
    draw(canvas, width, canvasHeight, span, placed, pinned, laneList, brush, panning ? null : hover);
  });

  function colors(target: HTMLCanvasElement) {
    if (colorCache && cachedPaint === paint) return colorCache;
    const style = getComputedStyle(target);
    const read = (name: string) => style.getPropertyValue(name).trim();
    const levels = new Map<number, string>();
    levels.set(-1, read(levelVar(-1)));
    for (let rank = 0; rank < LEVELS.length; rank++) levels.set(rank, read(levelVar(rank)));
    colorCache = {
      sans: read('--sans') || 'sans-serif',
      rule: read('--rule'),
      ink: read('--ink'),
      ink2: read('--ink-2'),
      signal: read('--signal'),
      paper: read('--paper'),
      levels,
    };
    cachedPaint = paint;
    return colorCache;
  }

  function plotWidth(): number {
    return Math.max(1, width - padLeft(width) - PAD_R);
  }

  function timeAt(x: number): number {
    const s = span as Span;
    return s.from + ((x - padLeft(width)) / plotWidth()) * (s.to - s.from);
  }

  function clampPlotX(x: number): number {
    const pad = padLeft(width);
    return Math.min(Math.max(pad, width - PAD_R), Math.max(pad, x));
  }

  /** Move the window now, and make it the page's time range once the person stops. */
  function commit(next: Span): void {
    span = next;
    clearTimeout(sync);
    sync = setTimeout(() => {
      const t: [number, number] = [Math.floor(next.from), Math.ceil(next.to)];
      if (Math.abs(t[0]) > TIME_LIMIT || Math.abs(t[1]) > TIME_LIMIT) return;
      written = `${t[0]}~${t[1]}`;
      view.replaceNext = true;
      view.t = t;
    }, 400);
  }

  function everything(): void {
    if (!extent) return;
    clearTimeout(sync);
    written = null;
    span = padded(extent);
    view.t = null;
  }

  function zoomBy(factor: number): void {
    if (span && extent) commit(zoomAt(span, (span.from + span.to) / 2, factor, extent));
  }

  function openWindowInExplore(): void {
    if (!span) return;
    clearTimeout(sync);
    const t: [number, number] = [Math.floor(span.from), Math.ceil(span.to)];
    if (Math.abs(t[0]) > TIME_LIMIT || Math.abs(t[1]) > TIME_LIMIT) return;
    view.t = t;
    view.route = 'explore';
  }

  function filterLane(lane: string): void {
    if (!lane) return;
    const result = applyFilter(view.q, 'tactic', { op: 'equals', value: lane, negate: false }, schema, { shortcut: true });
    if ('query' in result) view.q = result.query;
  }

  function toggleLevel(level: string): void {
    const nextFilter = activeLevel === level.toLowerCase() ? null : { op: 'equals' as const, value: level, negate: false };
    const result = applyFilter(view.q, 'level', nextFilter, schema, { shortcut: true });
    if ('query' in result) view.q = result.query;
  }

  function onpointerdown(event: PointerEvent): void {
    if (!span || !extent || !canvas || event.button !== 0) return;
    const start = span;
    const bounds = extent;
    const target = canvas;
    const rect = target.getBoundingClientRect();
    const brushing = event.shiftKey || mode === 'zoom';
    hover = null;
    if (brushing) {
      const startX = clampPlotX(event.clientX - rect.left);
      brush = { x0: startX, x1: startX };
      drag(event, target, {
        move: (_dx, e) => {
          const curX = clampPlotX(e.clientX - rect.left);
          brush = { x0: startX, x1: curX };
        },
        end: (_dx, e) => {
          const endX = clampPlotX(e.clientX - rect.left);
          brush = null;
          const lo = Math.min(startX, endX);
          const hi = Math.max(startX, endX);
          if (hi - lo < 2) return;
          let t0 = timeAt(lo);
          let t1 = timeAt(hi);
          if (t1 - t0 < MIN_SPAN) {
            const mid = (t0 + t1) / 2;
            t0 = mid - MIN_SPAN / 2;
            t1 = mid + MIN_SPAN / 2;
          }
          commit(clamp({ from: t0, to: t1 }, bounds));
        },
        click: (e) => {
          brush = null;
          const mark = hit(placed, e.clientX - rect.left, e.clientY - rect.top);
          if (mark) pin(mark);
        },
        cancel: () => {
          brush = null;
        },
      });
      return;
    }
    const scale = (start.to - start.from) / plotWidth();
    panning = true;
    drag(event, target, {
      move: (dx) => {
        span = pan(start, -dx * scale, bounds);
      },
      end: (dx) => {
        panning = false;
        commit(pan(start, -dx * scale, bounds));
      },
      click: (e) => {
        panning = false;
        const mark = hit(placed, e.clientX - rect.left, e.clientY - rect.top);
        if (mark) pin(mark);
      },
      cancel: () => {
        panning = false;
        span = start;
      },
    });
  }

  function onpointermove(event: PointerEvent): void {
    if (!span || !canvas || panning || brush) return;
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    const pad = padLeft(width);
    if (x < pad || x > width - PAD_R) {
      hover = null;
      return;
    }
    hover = { x, y, t: timeAt(x), mark: hit(placed, x, y) };
  }

  function ondblclick(event: MouseEvent): void {
    if (!span || !extent || !canvas) return;
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    if (x < padLeft(width) || x > width - PAD_R) return;
    commit(zoomAt(span, timeAt(x), 1 / 3, extent));
  }

  function stepPinned(delta: 1 | -1): void {
    const list = chronological;
    if (!list.length) return;
    const index = pinned ? list.findIndex((m) => m.lane === pinned?.lane && m.uid === pinned?.uid && m.first === pinned?.first) : -1;
    if (index < 0) pinned = delta === 1 ? list[0] : list[list.length - 1];
    else pinned = list[(index + delta + list.length) % list.length];
  }

  function onkeydown(event: KeyboardEvent): void {
    if (!span || !extent) return;
    const step = (span.to - span.from) / 10;
    if (event.key === 'ArrowLeft') commit(pan(span, -step, extent));
    else if (event.key === 'ArrowRight') commit(pan(span, step, extent));
    else if (event.key === '+' || event.key === '=') zoomBy(1 / 1.5);
    else if (event.key === '-') zoomBy(1.5);
    else if (event.key === '0') everything();
    else if (event.key === ']') stepPinned(1);
    else if (event.key === '[') stepPinned(-1);
    else if (event.key === 'Enter' && pinned) view.uid = pinned.uid;
    else if (event.key === 'Escape' && pinned && !event.defaultPrevented && pageTopLayer() === null) pinned = null;
    else return;
    event.preventDefault();
    event.stopPropagation();
  }

  function pin(mark: Mark): void {
    pinned = mark;
    view.uid = mark.uid;
  }

  function showAll(mark: Mark): void {
    const filter = showFilter(mark);
    if (!filter) return;
    view.t = filter.t;
    view.q = appendRaw(view.q, filter.term);
    view.route = 'explore';
  }

  function trim(ctx: CanvasRenderingContext2D, text: string, max: number): string {
    if (ctx.measureText(text).width <= max) return text;
    let s = text;
    while (s.length > 1 && ctx.measureText(`${s}…`).width > max) s = s.slice(0, -1);
    return `${s}…`;
  }

  function draw(
    target: HTMLCanvasElement | undefined,
    w: number,
    h: number,
    s: Span | null,
    shown: Placed[],
    pin: Mark | null,
    names: string[],
    selection: { x0: number; x1: number } | null,
    hovered: { x: number; y: number; t: number; mark: Placed | null } | null,
  ): void {
    if (!target || w <= 0 || !s) return;
    const ratio = window.devicePixelRatio || 1;
    const pw = Math.round(w * ratio);
    const ph = Math.round(h * ratio);
    if (target.width !== pw || target.height !== ph) {
      target.width = pw;
      target.height = ph;
    }
    const ctx = target.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const palette = colors(target);
    const pad = padLeft(w);
    const plot = Math.max(1, w - pad - PAD_R);
    const bottom = PAD_T + Math.max(1, names.length) * (LANE_H + LANE_GAP);
    ctx.font = `12px ${palette.sans}`;
    ctx.textBaseline = 'middle';
    const nextLabelKey = `${pad}\u0000${paint}\u0000${names.join('\u0001')}`;
    if (nextLabelKey !== labelCacheKey) {
      labelCacheKey = nextLabelKey;
      labelCache.clear();
      for (const lane of names) labelCache.set(lane, trim(ctx, laneLabel(lane), pad - 16));
    }
    names.forEach((lane, i) => {
      const y = PAD_T + i * (LANE_H + LANE_GAP);
      if (i % 2 === 0) {
        ctx.fillStyle = palette.rule;
        ctx.globalAlpha = 0.35;
        ctx.fillRect(pad, y, plot, LANE_H);
        ctx.globalAlpha = 1;
      }
      ctx.fillStyle = lane ? palette.ink : palette.ink2;
      ctx.textAlign = 'right';
      ctx.fillText(labelCache.get(lane) ?? laneLabel(lane), pad - 10, y + LANE_H / 2);
    });
    const spanWidth = s.to - s.from;
    ctx.textAlign = 'center';
    ctx.strokeStyle = palette.rule;
    ctx.lineWidth = 1;
    let labelEnd = -Infinity;
    const tickList = ticks(s);
    for (let i = 0; i < tickList.length; i++) {
      const t = tickList[i];
      const x = Math.round(pad + ((t - s.from) / spanWidth) * plot) + 0.5;
      ctx.beginPath();
      ctx.moveTo(x, PAD_T);
      ctx.lineTo(x, bottom);
      ctx.stroke();
      // On a narrow canvas the gridlines stay but a label that would touch its neighbour is left out.
      const label = formatTick(t, spanWidth, s, i === 0);
      const half = ctx.measureText(label).width / 2;
      if (x - half < labelEnd + 8 || x + half > w) continue;
      labelEnd = x + half;
      ctx.fillStyle = palette.ink2;
      ctx.fillText(label, x, bottom + 13);
    }
    if (selection) {
      const x0 = Math.min(selection.x0, selection.x1);
      const x1 = Math.max(selection.x0, selection.x1);
      ctx.fillStyle = palette.signal;
      ctx.globalAlpha = 0.14;
      ctx.fillRect(x0, PAD_T, Math.max(1, x1 - x0), bottom - PAD_T);
      ctx.globalAlpha = 1;
      ctx.fillRect(x0, PAD_T, 1, bottom - PAD_T);
      ctx.fillRect(Math.max(x0, x1 - 1), PAD_T, 1, bottom - PAD_T);
    }
    // Sorted ascending by severity in place(): in dense bursts Critical/High paint on top.
    for (const mark of shown) {
      ctx.fillStyle = palette.levels.get(mark.lvl) ?? palette.levels.get(-1) ?? palette.ink;
      ctx.globalAlpha = 0.85;
      ctx.beginPath();
      ctx.arc(mark.x, mark.y, mark.r, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;
    if (hovered && !selection) {
      const cx = Math.round(hovered.x) + 0.5;
      ctx.strokeStyle = palette.ink2;
      ctx.globalAlpha = 0.45;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(cx, PAD_T);
      ctx.lineTo(cx, bottom);
      ctx.stroke();
      ctx.globalAlpha = 1;
      const tag = `${isoTime(hovered.t, false)} UTC`;
      const tw = ctx.measureText(tag).width + 10;
      const th = 18;
      const tx = Math.min(w - PAD_R - tw, Math.max(pad, cx - tw / 2));
      ctx.fillStyle = palette.paper;
      ctx.strokeStyle = palette.rule;
      ctx.fillRect(tx, PAD_T + 2, tw, th);
      ctx.strokeRect(tx + 0.5, PAD_T + 2.5, tw - 1, th - 1);
      ctx.fillStyle = palette.ink;
      ctx.textAlign = 'left';
      ctx.fillText(tag, tx + 5, PAD_T + 2 + th / 2);
      if (hovered.mark) {
        ctx.strokeStyle = palette.ink;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(hovered.mark.x, hovered.mark.y, hovered.mark.r + 3, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
    const ringed = pin ? shown.find((mark) => mark.lane === pin.lane && mark.uid === pin.uid) : undefined;
    if (ringed) {
      ctx.strokeStyle = palette.signal;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(ringed.x, ringed.y, ringed.r + 3, 0, Math.PI * 2);
      ctx.stroke();
    }
  }
</script>

<main class="timeline" aria-busy={pending}>
  <header class="bar">
    <h1 tabindex="-1">Timeline</h1>
    {#if span}
      <span class="window">{isoTime(span.from, false)} – {isoTime(span.to, false)} UTC ({formatSpanDuration(span.to - span.from)})</span>
    {/if}
    <div class="controls">
      <div class="mode-group" role="group" aria-label="Drag mode">
        <button type="button" aria-pressed={mode === 'pan'} onclick={() => (mode = 'pan')}>Pan</button>
        <button type="button" aria-pressed={mode === 'zoom'} onclick={() => (mode = 'zoom')}>Zoom</button>
      </div>
      <button type="button" onclick={() => zoomBy(1 / 1.5)}>Zoom in</button>
      <button type="button" onclick={() => zoomBy(1.5)}>Zoom out</button>
      <button type="button" onclick={everything}>Show everything</button>
      <button type="button" aria-pressed={hideEmpty} onclick={() => (hideEmpty = !hideEmpty)}>Hide empty lanes</button>
      <button type="button" disabled={!span} onclick={openWindowInExplore}>Open window in Explore</button>
    </div>
    <p class="note">Drag to {mode === 'zoom' ? 'brush-zoom' : 'pan'}, Shift+drag to zoom, double-click or Ctrl/⌘+wheel to zoom, [ and ] step marks, Enter opens one{filtered ? ' (filtered)' : ''}.</p>
  </header>
  <output id="timeline-marks" hidden data-count={pending ? '' : placed.length} data-from={pending || !marks ? '' : marks.from} data-to={pending || !marks ? '' : marks.to}></output>
  {#if failure}
    <p class="note failure" role="alert">The timeline could not be drawn: {failure}. Change the search, or reload the page if this repeats.</p>
  {:else if stopped}
    <p class="note pad" role="status">Stopped. <button type="button" class="again" onclick={runAgain}>Run again</button></p>
  {:else if extent === null}
    <p class="note pad">No detection in this package has a time, so there is nothing to place on a timeline. Detections lists them all.</p>
  {:else}
    <div class="plot" class:stale={pending && marks !== null} aria-busy={pending} bind:clientWidth={width}>
      {#if pending && marks === null}<div class="waiting"><Placeholder label="Placing the detections in time" lines={3} /></div>{/if}
      <!-- svelte-ignore a11y_no_interactive_element_to_noninteractive_role -->
      <!-- A canvas has no native role for this; the key handler and the note below make it operable. -->
      <canvas
        id="timeline-canvas"
        bind:this={canvas}
        class:pointer={hover?.mark !== null && hover?.mark !== undefined && !panning && !brush}
        class:grabbing={panning}
        class:zoom-mode={mode === 'zoom' || brush !== null}
        role="application"
        aria-roledescription="timeline"
        tabindex="0"
        style:height={`${canvasHeight}px`}
        aria-label="Detections over time, one lane per ATT&CK tactic. Left and right arrows move, plus and minus zoom, 0 shows everything, bracket keys step marks, Enter opens the pinned mark."
        {onpointerdown}
        {onpointermove}
        onpointerleave={() => (hover = null)}
        {ondblclick}
        {onkeydown}
      ></canvas>
      {#if width > 0 && span}
        {@const gutter = padLeft(width)}
        {#each laneList as lane, i (lane)}
          {#if lane}
            <button type="button" class="lane-hit"
              style:top={`${12 + PAD_T + i * (LANE_H + LANE_GAP)}px`}
              style:left="16px"
              style:width={`${Math.max(1, gutter - 6)}px`}
              style:height={`${LANE_H}px`}
              aria-label={`Filter by tactic ${laneLabel(lane)}`}
              title={`Filter by ${laneLabel(lane)}`}
              onclick={() => filterLane(lane)}></button>
          {/if}
        {/each}
      {/if}
      {#if hover?.mark && !panning && !brush}
        {@const hm = hover.mark}
        {@const rightSide = hover.x > width / 2}
        <div class="tip"
          style:top={`${Math.max(8, Math.min(canvasHeight - 64, hover.y - 12))}px`}
          style:left={rightSide ? undefined : `${Math.min(width - 20, hover.x + 14)}px`}
          style:right={rightSide ? `${Math.max(16, width - hover.x + 14)}px` : undefined}>
          <strong>{laneLabel(hm.lane)}</strong>
          <span class="tip-sev"><i style:background={levelInk(hm.lvl)}></i>{levelName(hm.lvl) ?? 'unknown'} · {formatCount(hm.n)} {hm.n === 1 ? 'event' : 'events'}</span>
          <span class="tip-time">{isoTime(hm.first)} – {isoTime(hm.last)} UTC</span>
        </div>
      {/if}
    </div>
    <p class="key dims" aria-busy={pending}>
      Highest detection level (click to filter):
      {#each LEVELS as level, rank (level)}
        <button type="button" class="swatch filter-swatch" aria-pressed={activeLevel === level} onclick={() => toggleLevel(level)}>
          <i style:background={levelInk(rank)}></i>{level}
        </button>
      {/each}
      {#if marks?.rows.some((mark) => mark.lvl === -1)}<span class="swatch"><i style:background={levelInk(-1)}></i>unknown</span>{/if}
    </p>
    {#if timeless}
      <p class="key" id="timeline-timeless" data-count={timeless}>
        {formatCount(timeless)} {timeless === 1 ? 'event' : 'events'} with detections matching the filters {timeless === 1 ? 'has' : 'have'} no time and {timeless === 1 ? 'is' : 'are'} not drawn.
      </p>
    {/if}
    <!-- Right after the canvas, so a mark clicked there is one tab away from its Explore button. -->
    {#if pinned}
      <p class="pinned" role="status">
        {formatCount(pinned.n)} {pinned.n === 1 ? 'event' : 'events'} under {laneLabel(pinned.lane)}, highest level {levelName(pinned.lvl) ?? 'unknown'},
        from {isoTime(pinned.first)} to {isoTime(pinned.last)} UTC. The drawer shows the earliest.
        {#if pinned.n > 1 && pinned.lane}<button type="button" onclick={() => pinned && showAll(pinned)}>Show these {formatCount(pinned.n)} in Explore</button>
        {:else if pinned.n > 1}Rules without a tactic have no search term, so Explore cannot list exactly these.{/if}
      </p>
    {/if}
    <div class="list" class:stale={pending && marks !== null} aria-busy={pending}>
      <button type="button" class="toggle" aria-expanded={listing} aria-controls="timeline-list" onclick={() => (listing = !listing)}>List the marks</button>
      {#if listing}
        <div id="timeline-list">
          {#if listed.count === 0}
            <p class="note">No marks in this window.</p>
          {:else}
            {#each listed.shown as group (group.lane)}
              {#if group.marks.length}
                <h2 data-lane={group.lane} data-events={group.total}>{laneLabel(group.lane)}, {formatCount(group.total)} {group.total === 1 ? 'event' : 'events'}</h2>
                <ul>
                  {#each group.marks as mark (`${mark.lane}:${mark.b}`)}
                    <li>
                      <button type="button" class="mark" onclick={() => pin(mark)}>
                        <span class="list-swatch" aria-hidden="true" style:background={levelInk(mark.lvl)}></span>
                        {isoTime(mark.first)} to {isoTime(mark.last)} UTC, {formatCount(mark.n)} {mark.n === 1 ? 'event' : 'events'}, highest level {levelName(mark.lvl) ?? 'unknown'}
                      </button>
                      {#if mark.n > 1 && mark.lane}<button type="button" class="show" onclick={() => showAll(mark)}>Show in Explore</button>{/if}
                    </li>
                  {/each}
                </ul>
              {/if}
            {/each}
            {#if listed.count > LIST_CAP}<p class="note">First {LIST_CAP} of {formatCount(listed.count)} marks. Zoom in to list the rest.</p>{/if}
          {/if}
        </div>
      {/if}
    </div>
  {/if}
</main>

<style>
  .timeline { min-height: 0; overflow: auto; background: var(--paper); }
  .bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; padding: 12px 16px; background: var(--panel); border-bottom: 1px solid var(--rule); }
  h1 { margin: 0; font-size: var(--t-18); }
  .window { font: 400 var(--t-12) / 1.4 var(--mono); color: var(--ink-2); font-variant-numeric: tabular-nums; }
  .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
  .mode-group { display: inline-flex; }
  .mode-group button:first-child { border-radius: var(--radius) 0 0 var(--radius); }
  .mode-group button:last-child { border-radius: 0 var(--radius) var(--radius) 0; margin-left: -1px; }
  .controls button, .pinned button, .again { min-height: 28px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 3px 10px; cursor: pointer; font-size: var(--t-13); }
  .controls button:disabled { opacity: 0.5; cursor: default; }
  .controls button[aria-pressed='true'] { position: relative; z-index: 1; border-color: var(--signal); color: var(--signal); }
  .plot { position: relative; padding: 12px 16px; }
  /* Over the empty lanes, which keep their height for the marks to come. */
  .waiting { position: absolute; top: 12px; left: 16px; right: 16px; padding: 8px 12px; background: var(--paper); }
  canvas { display: block; width: 100%; cursor: grab; touch-action: pan-y; }
  canvas.zoom-mode { cursor: crosshair; }
  canvas.grabbing { cursor: grabbing; }
  canvas.pointer { cursor: pointer; }
  .lane-hit { position: absolute; padding: 0; background: transparent; border: 0; border-radius: var(--radius); cursor: pointer; }
  .lane-hit:hover { background: color-mix(in srgb, var(--signal) 10%, transparent); }
  .tip { position: absolute; z-index: 5; display: grid; gap: 2px; max-width: 24rem; padding: 6px 10px; background: var(--paper); border: 1px solid var(--rule); border-radius: var(--radius); box-shadow: 0 4px 14px rgb(0 0 0 / 0.16); font-size: var(--t-12); pointer-events: none; }
  .tip strong { font-size: var(--t-13); }
  .tip-sev { display: inline-flex; align-items: center; gap: 6px; color: var(--ink); }
  .tip-sev i { display: inline-block; width: 8px; height: 8px; border-radius: 50%; }
  .tip-time { font-family: var(--mono); color: var(--ink-2); white-space: nowrap; }
  .stale { opacity: 0.5; transition: opacity var(--motion); }
  .note { margin: 0; color: var(--ink-2); font-size: var(--t-13); }
  .pad { margin: 12px 16px; }
  .pinned button { display: block; margin-top: 8px; }
  /* Below 1400px the open drawer overlays the right of the view, and the pinned mark's note must stay clear of it; above, the shell already reserves that space. */
  @media (min-width: 1000px) and (max-width: 1399.98px) { .pinned { max-width: calc(100% - var(--drawer-w) - 32px); } }
  .pinned { margin: 0 16px 16px; padding: 8px 12px; border-left: 3px solid var(--signal); background: var(--panel); font-size: var(--t-13); }
  .key { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 10px; margin: 0 16px 8px; font-size: var(--t-12); color: var(--ink-2); }
  .swatch { display: inline-flex; align-items: center; gap: 4px; }
  .swatch i { display: inline-block; width: 8px; height: 8px; border-radius: 50%; }
  .filter-swatch { background: none; border: 1px solid transparent; border-radius: var(--radius); padding: 1px 6px; min-height: 22px; cursor: pointer; color: var(--ink-2); font-size: var(--t-12); }
  .filter-swatch:hover { border-color: var(--rule); color: var(--ink); }
  .filter-swatch[aria-pressed='true'] { border-color: var(--signal); color: var(--signal); font-weight: 600; }
  .list { margin: 0 16px 12px; font-size: var(--t-13); }
  .toggle { min-height: 28px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 3px 10px; cursor: pointer; }
  .list h2 { margin: 12px 0 4px; font-size: var(--t-13); font-weight: 600; }
  .list ul { margin: 0; padding: 0; list-style: none; }
  .list li { display: flex; align-items: center; gap: 8px; border-bottom: 1px solid var(--rule); }
  .mark { display: inline-flex; align-items: center; gap: 8px; flex: 1; min-width: 0; min-height: 28px; text-align: left; background: none; border: 0; padding: 3px 4px; cursor: pointer; font-variant-numeric: tabular-nums; }
  .list-swatch { flex: none; display: inline-block; width: 8px; height: 8px; border-radius: 50%; }
  .show { flex: none; min-height: 24px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 1px 8px; font-size: var(--t-12); cursor: pointer; }
  .failure { color: var(--danger); margin: 12px 16px; }
</style>
