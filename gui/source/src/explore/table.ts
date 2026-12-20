import type { Field, Schema } from '../engine/schema';
import { LEVEL_SORT } from '../state/hash';
import { asciiLower, ident } from '../engine/sql';
import type { Node } from '../search/parse';
import { findShortcut } from '../search/shortcuts';

export const ROW = 28;
/** The sticky header, column names over the filter row, which sits inside the scroller above the rows. */
export const HEAD = 62;
export const PAGE = 200;
/** Under every browser's limit on an element's height; Firefox's, near 17.9M px, is the lowest. */
export const HEIGHT_CAP = 8_000_000;

/**
 * Text sorts by this many leading characters. Sorting on whole values holds
 * every one of them at once, and long rendered messages fill the engine's
 * memory long before a million of them are in order.
 */
export const SORT_PREFIX = 128;

/** The column a list is ordered by besides time: a field, or each event's highest detection level. */
export type SortKey = Field | 'level';

const pivotFields = new Set(['channel', 'eventid', ...(findShortcut('host')?.fields ?? []).map(asciiLower)]);
const indexShortcuts = new Set(['rule', 'rulekey', 'level', 'tactic', 'technique', 'weekday', 'hour', 'uids', 'host']);

/** Time, detection and indexed full-text filters use _zl_time and _zl_uid, present in either table. */
export function indexCovers(tree: Node | null, onIndex = false): boolean {
  if (tree === null) return true;
  if (tree.kind === 'term') {
    if (tree.field === null) return onIndex;
    if (!tree.fieldQuoted && indexShortcuts.has(asciiLower(tree.field))) return true;
    return pivotFields.has(asciiLower(tree.field));
  }
  if (tree.kind === 'not') return indexCovers(tree.item, onIndex);
  return tree.items.every((item) => indexCovers(item, onIndex));
}

export interface ExploreCounts {
  events: number;
  dated: number;
}

/** The ordered result list every page, count and export reads, rebuilt once per filter change. */
export function idsSql(where: string, desc: boolean, sort: SortKey | null = null, index?: ExploreCounts): string {
  const order = desc ? 'DESC' : 'ASC';
  if (sort === null && index) {
    const mixedTimes = index.dated > 0 && index.dated < index.events;
    let position = '_zl_pos';
    if (where !== 'TRUE') {
      const keys = desc && mixedTimes ? '(_zl_time IS NULL), _zl_pos DESC' : `_zl_pos ${order}`;
      position = `row_number() OVER (ORDER BY ${keys}) - 1`;
    } else if (desc) {
      // Reverse the dated and timeless groups independently to keep NULLS LAST.
      position = mixedTimes
        ? `CASE WHEN _zl_time IS NULL THEN ${index.events + index.dated - 1} ELSE ${index.dated - 1} END - _zl_pos`
        : `${index.events - 1} - _zl_pos`;
    }
    return `CREATE OR REPLACE TEMP TABLE view_ids AS SELECT (${position})::BIGINT AS _zl_pos, _zl_uid FROM explore WHERE ${where}`;
  }
  // NULLS LAST in both directions keeps events without a time at the end, listed rather than lost.
  if (sort === null) {
    return (
      `CREATE OR REPLACE TEMP TABLE view_ids AS SELECT (row_number() OVER (ORDER BY _zl_time ${order} NULLS LAST, ` +
      `_zl_uid ${order}) - 1)::BIGINT AS _zl_pos, _zl_uid FROM events WHERE ${where}`
    );
  }
  // The key is computed below the window, which then holds only it: written inside the ORDER BY,
  // the window would keep each event's whole value. The filter stays alone with events, where
  // its bare _zl_uid cannot be ambiguous.
  const filtered = `SELECT _zl_uid, _zl_time FROM events WHERE ${where}`;
  const keyed =
    sort === 'level'
      ? `SELECT e._zl_uid, e._zl_time, l._zl_lvl AS k FROM (${filtered}) e LEFT JOIN event_levels l ON l._zl_uid = e._zl_uid`
      : `SELECT _zl_uid, _zl_time, ${sortValue(sort)} AS k FROM events WHERE ${where}`;
  return (
    `CREATE OR REPLACE TEMP TABLE view_ids AS SELECT (row_number() OVER (ORDER BY k ${order} NULLS LAST, ` +
    `_zl_time ASC NULLS LAST, _zl_uid ASC) - 1)::BIGINT AS _zl_pos, _zl_uid FROM (${keyed})`
  );
}

/** The sort a link asks for; a column the package does not have orders by time, as no sort does. */
export function resolveSort(sort: string | null, schema: Schema): SortKey | null {
  if (sort === null) return null;
  if (sort === LEVEL_SORT) return 'level';
  return schema.find(sort) ?? null;
}

function sortValue(field: Field): string {
  const column = ident(field.name);
  return field.type === 'VARCHAR' ? `lower(left(${column}, ${SORT_PREFIX}))` : column;
}

export const TIME_WIDTH = 224;
export const LEVEL_WIDTH = 112;
/** A column without a width of its own shares the room left, never narrower than this. */
export const COLUMN_WIDTH = 160;

/** A column's width from the link, whatever the case of the name it was kept under. */
export function widthOf(widths: Record<string, number>, field: Field): number | null {
  const key = Object.keys(widths).find((name) => asciiLower(name) === field.key);
  return key === undefined ? null : widths[key];
}

/** The grid's column tracks; `live` is a width being dragged, shown before it is kept. */
export function columnTracks(columns: Field[], widths: Record<string, number>, live: { key: string; width: number } | null = null): string {
  const tracks = columns.map((field) => {
    const width = live?.key === field.key ? live.width : widthOf(widths, field);
    return width === null ? `minmax(${COLUMN_WIDTH}px, 1fr)` : `${width}px`;
  });
  return [`${TIME_WIDTH}px`, `${LEVEL_WIDTH}px`, ...tracks].join(' ');
}

export function tableMinWidth(columns: Field[], widths: Record<string, number>, live: { key: string; width: number } | null = null): number {
  return columns.reduce((sum, field) => sum + ((live?.key === field.key ? live.width : widthOf(widths, field)) ?? COLUMN_WIDTH), TIME_WIDTH + LEVEL_WIDTH);
}

/** Where a dragged column lands: the gap before the first column whose middle is right of the pointer. */
export function dropGap(centers: number[], x: number): number {
  return centers.filter((center) => center < x).length;
}

/** Maximum characters fetched per VARCHAR cell in Explore's grid; DetailDrawer and exports read full values. */
export const CELL_MAX_CHARS = 2048;

export const COUNT_SQL =
  'SELECT count(*)::DOUBLE AS n, count(l._zl_lvl)::DOUBLE AS d FROM view_ids v LEFT JOIN event_levels l ON l._zl_uid = v._zl_uid';

export const COUNT_ONLY_SQL = 'SELECT count(*)::DOUBLE AS n FROM view_ids';

export interface PageRow {
  _zl_pos: number;
  _zl_uid: number;
  _zl_t: number | null;
  _zl_lvl: number | null;
  _zl_part?: number | null;
  _zl_spelling?: string | null;
  [value: `_zl_v${number}`]: string | null;
}

/**
 * Rows from..to-1 of a result list. Values come back as text, so 64-bit
 * integers reach JavaScript exactly, and under positional aliases, so no
 * field name can collide with another or with the viewer's own columns.
 * `maxChars` caps VARCHAR cells only when reading `view_ids`, never exports.
 */
export function pageSql(
  fields: Field[],
  from: number,
  to: number,
  source: 'view_ids' | 'export_ids' = 'view_ids',
  names = false,
  maxChars?: number,
): string {
  const cap = source === 'view_ids' && maxChars !== undefined && Number.isSafeInteger(maxChars) && maxChars > 0 ? maxChars : null;
  const values = fields.map((field, i) => {
    const column = `e.${ident(field.name)}`;
    const expr = field.type === 'VARCHAR'
      ? (cap !== null ? `left(${column}, ${cap})` : column)
      : `CAST(${column} AS VARCHAR)`;
    return `${expr} AS _zl_v${i}`;
  });
  const spelling = names ? ['e._zl_part', 'e._zl_spelling'] : [];
  const columns = ['v._zl_pos', 'v._zl_uid', 'epoch_ms(e._zl_time)::DOUBLE AS _zl_t', 'l._zl_lvl', ...spelling, ...values];
  return (
    `SELECT ${columns.join(', ')} FROM ${source} v JOIN events e ON e._zl_uid = v._zl_uid ` +
    `LEFT JOIN event_levels l ON l._zl_uid = v._zl_uid WHERE v._zl_pos >= ${from} AND v._zl_pos < ${to} ORDER BY v._zl_pos`
  );
}

export interface Slice {
  /** Height of the scrolled content. */
  height: number;
  first: number;
  /** Offset of the first rendered row within the scrolled content. */
  top: number;
  count: number;
}

/**
 * Which rows to render for a scroll position. Past HEIGHT_CAP the content
 * stops growing and scrolling maps proportionally onto row positions, so the
 * last of millions of rows is still reachable.
 */
export function geometry(total: number, viewport: number, scrollTop: number, row = ROW, cap = HEIGHT_CAP): Slice {
  const visible = Math.ceil(viewport / row) + 1;
  const full = total * row;
  if (full <= cap) {
    const first = Math.min(Math.max(0, Math.floor(scrollTop / row)), Math.max(0, total - 1));
    return { height: full, first, top: first * row, count: Math.max(0, Math.min(visible, total - first)) };
  }
  const exact = progressOf(scrollTop, viewport, cap) * Math.max(0, total - viewport / row);
  const first = Math.floor(exact);
  return { height: cap, first, top: scrollTop - (exact - first) * row, count: Math.min(visible, total - first) };
}

/**
 * The page to load next: the first one the visible rows need that has not
 * loaded. One page is requested at a time, so a fast scroll leaves at most
 * one stale request queued ahead of the rows it stops on.
 */
export function nextPage(slice: Pick<Slice, 'first' | 'count'>, loaded: Set<number> | ((page: number) => boolean), size = PAGE): number | null {
  if (slice.count <= 0) return null;
  const has = typeof loaded === 'function' ? loaded : (page: number) => loaded.has(page);
  const last = Math.floor((slice.first + slice.count - 1) / size);
  for (let page = Math.floor(slice.first / size); page <= last; page++) {
    if (!has(page)) return page;
  }
  return null;
}

function progressOf(scrollTop: number, viewport: number, cap: number): number {
  const range = cap - viewport;
  return range > 0 ? Math.min(1, Math.max(0, scrollTop / range)) : 0;
}

/** The scroll position that brings a row into view, moving as little as possible. */
export function ensureVisible(position: number, scrollTop: number, total: number, viewport: number, row = ROW, cap = HEIGHT_CAP): number {
  const slice = geometry(total, viewport, scrollTop, row, cap);
  const rowTop = slice.top + (position - slice.first) * row - scrollTop;
  if (rowTop >= 0 && rowTop + row <= viewport) return scrollTop;
  if (total * row <= cap) return rowTop < 0 ? position * row : position * row + row - viewport;
  const span = Math.max(1, total - viewport / row);
  const exact = rowTop < 0 ? position : position + 1 - viewport / row;
  return Math.min(1, Math.max(0, exact / span)) * (cap - viewport);
}

/**
 * Where a wheel turn leaves the list. Below the height cap it is the
 * browser's own scrolling; past it, scroll positions map to rows
 * proportionally, so a notch would jump thousands of rows. It moves the rows
 * the notch would move below the cap instead.
 */
export function wheelScroll(scrollTop: number, deltaY: number, total: number, viewport: number, row = ROW, cap = HEIGHT_CAP): number {
  if (total * row <= cap) return scrollTop + deltaY;
  const range = cap - viewport;
  const span = Math.max(1, total - viewport / row);
  const exact = Math.min(1, Math.max(0, scrollTop / range)) * span + deltaY / row;
  return Math.min(1, Math.max(0, exact / span)) * range;
}

/** A wheel event's vertical travel in pixels: lines count as rows, pages as the viewport. */
export function wheelDelta(event: { deltaY: number; deltaMode: number }, viewport: number, row = ROW): number {
  if (event.deltaMode === 1) return event.deltaY * row;
  if (event.deltaMode === 2) return event.deltaY * viewport;
  return event.deltaY;
}

/**
 * The next unrounded scroll position of a wheel turn. A scrollTop holds whole
 * pixels, and past the height cap a row is a few pixels, so a slow trackpad's
 * 1 px deltas would round away one by one. The unrounded position is kept
 * between turns and dropped when the real scrollTop moved by other means.
 */
export function wheelPosition(kept: number | null, scrollTop: number, deltaY: number, total: number, viewport: number): number {
  const from = kept !== null && Math.abs(Math.round(kept) - scrollTop) < 1 ? kept : scrollTop;
  return wheelScroll(from, deltaY, total, viewport);
}

/** Where an event sits in the result list; no row when the list leaves it out. */
export function positionSql(uid: number): string {
  if (!Number.isSafeInteger(uid) || uid < 0) throw new Error(`${uid} is not an event id`);
  return `SELECT _zl_pos FROM view_ids WHERE _zl_uid = ${uid}`;
}

/** The scroll position that puts a row in the middle of the viewport, as near as the list's ends allow. */
export function centerScroll(position: number, total: number, viewport: number, row = ROW, cap = HEIGHT_CAP): number {
  if (total * row <= cap) return Math.min(Math.max(0, total * row - viewport), Math.max(0, position * row + row / 2 - viewport / 2));
  const span = Math.max(1, total - viewport / row);
  const exact = position - viewport / row / 2;
  return Math.min(1, Math.max(0, exact / span)) * (cap - viewport);
}
