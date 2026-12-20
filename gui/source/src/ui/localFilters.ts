/**
 * Column filters for a table of its own rows, such as Entities or the SQL
 * console's results. They use the cell syntax and the search grammar of the
 * events table, kept in the table's own filter text rather than the page's
 * search, and compiled against the table's columns into an outer WHERE.
 */
import { Schema } from '../engine/schema';
import { asciiLower, ident } from '../engine/sql';
import { type Applied, applyFilter } from '../explore/header';
import { csvLine } from '../explore/export';
import { compile } from '../search/compile';
import { type Bound, CellError, type ColumnFilter, cellText, columnState, parseCell } from '../search/filters';
import { parse } from '../search/parse';
import { TIME_LIMIT } from '../state/hash';
import { formatCount, isoTime } from './format';

export const TEXT_HINT = 'Contains this text; a whole number is exact. =x is exact, * a wildcard, "…" literal, >5 compares, ! leaves out; Enter applies';
const NUMBER_HINT = '>=10 or >=1 <10 compares, 5 is exact, * has a value, ! leaves out; Enter applies';
const TIME_HINT = '>=2021-06-03 or <2021-06-03 08:00 compares, in UTC; * has a value, ! leaves out; Enter applies';

export function cellHint(type: LocalType): string {
  return type === 'time' ? TIME_HINT : type === 'number' ? NUMBER_HINT : TEXT_HINT;
}

/** Times are epoch milliseconds, shown and typed as UTC dates. */
export type LocalType = 'text' | 'number' | 'time';

export interface LocalColumn {
  /** The column's name in the table's SQL. */
  name: string;
  type: LocalType;
}

/** A column as a table shows it: its name in the SQL, its header, and how a cell reads when not as its value. */
export interface TableColumn<Row> {
  column: LocalColumn;
  label: string;
  show?: (row: Row) => string;
}

export interface LocalSort {
  column: string;
  desc: boolean;
}

/** The table's columns as the compiler reads fields; a quoted name keeps a shortcut's name a column. */
export function localSchema(columns: LocalColumn[]): Schema {
  return new Schema(
    columns.map((column) => ({ name: column.name, key: asciiLower(column.name), type: column.type === 'text' ? 'VARCHAR' : 'DOUBLE', count: 0 })),
    [],
  );
}

export function localWhere(filters: string, schema: Schema): string {
  return filters ? compile(parse(filters), schema) : 'TRUE';
}

const DATE = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?)?Z?$/;

/** A UTC date as typed in a cell, in milliseconds; null when it is no such date. */
function dateMs(text: string): number | null {
  const match = DATE.exec(text);
  if (!match) return null;
  const [year, month, day, hour = '0', minute = '0', second = '0', fraction = '0'] = match.slice(1);
  const ms = Date.UTC(Number(year), Number(month) - 1, Number(day), Number(hour), Number(minute), Number(second), Number(fraction.padEnd(3, '0')));
  // Date.UTC rolls 2021-13-40 over into 2022; such a date was a typing mistake.
  return isoTime(ms).startsWith(`${year}-${month}-${day}`) ? ms : null;
}

/** A time as a cell shows it: the date, then the time when there is one, to the millisecond when it has them. */
function dateText(ms: number): string {
  const full = isoTime(ms);
  if (full.endsWith(' 00:00:00.000')) return full.slice(0, 10);
  if (full.endsWith(':00.000')) return full.slice(0, 16);
  return full.endsWith('.000') ? full.slice(0, 19) : full;
}

function timeFilter(text: string): ColumnFilter | null {
  // A comparison with no spaces in its dates, so the bounds split where the next operator starts.
  const filter = parseCell(text.replace(/([<>]=?)\s+/g, '$1').replace(/(\d)[T ](\d)/g, '$1T$2'), true);
  if (filter === null || filter.op === 'present') return filter;
  if (filter.op !== 'compare') throw new CellError('Compare a time with >= or <, as in >=2021-06-03 or <2021-06-03 08:00 (UTC)');
  const bounds = filter.bounds.map((bound): Bound => {
    const ms = dateMs(bound.value);
    if (ms === null) throw new CellError(`A time is written 2021-06-03 or 2021-06-03 08:00, in UTC, not "${bound.value}"`);
    return { op: bound.op, value: String(ms) };
  });
  return { ...filter, bounds };
}

/** Parse a UTC time range from either `start..end` or `>=start <end` syntax into an exclusive `[lo, hi]` pair. */
export function parseTimeRangeInput(text: string): [number, number] | null | { problem: string } {
  const trimmed = text.trim();
  if (!trimmed) return null;
  if (trimmed.includes('..')) {
    const parts = trimmed.split('..').map((s) => s.trim());
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      return { problem: 'Write a range as 2026-03-14 14:00..2026-03-14 14:30 or >=2026-03-14 14:00 <2026-03-14 14:30 (UTC)' };
    }
    const lo = dateMs(parts[0]);
    const hi = dateMs(parts[1]);
    if (lo === null || hi === null) {
      return { problem: 'Use UTC timestamps like 2026-03-14 or 2026-03-14 14:00' };
    }
    if (hi <= lo) return { problem: 'The end time must be after the start time' };
    if (Math.abs(lo) > TIME_LIMIT || Math.abs(hi) > TIME_LIMIT) return { problem: 'Time is out of range' };
    return [lo, hi];
  }
  let filter: ColumnFilter | null;
  try {
    filter = timeFilter(trimmed);
  } catch (problem) {
    if (problem instanceof CellError) return { problem: problem.message };
    throw problem;
  }
  if (!filter || filter.op !== 'compare' || filter.negate) {
    return { problem: 'Provide both lower and upper bounds, e.g. >=2026-03-14 14:00 <2026-03-14 14:30 (UTC)' };
  }
  let lo: number | null = null;
  let hi: number | null = null;
  for (const bound of filter.bounds) {
    const ms = Number(bound.value);
    if (bound.op === '>=' || bound.op === '>') {
      const next = bound.op === '>' ? ms + 1 : ms;
      lo = lo === null ? next : Math.max(lo, next);
    } else {
      const next = bound.op === '<=' ? ms + 1 : ms;
      hi = hi === null ? next : Math.min(hi, next);
    }
  }
  if (lo === null || hi === null) {
    return { problem: 'Provide both a start and end bound, e.g. >=2026-03-14 14:00 <2026-03-14 14:30 (UTC)' };
  }
  if (hi <= lo) return { problem: 'The end time must be after the start time' };
  if (Math.abs(lo) > TIME_LIMIT || Math.abs(hi) > TIME_LIMIT) return { problem: 'Time is out of range' };
  return [lo, hi];
}

/** Build a spreadsheet-safe UTF-8 CSV string (with BOM) from a LocalTable's rows. */
export function localCsv<T extends object>(columns: TableColumn<T>[], rows: T[], missing = ''): string {
  const numeric = columns.map((c) => c.column.type === 'number');
  const lines = [csvLine(columns.map((c) => c.label))];
  for (const row of rows) {
    const record = row as Record<string, unknown>;
    const values = columns.map((col) => {
      if (col.show) return col.show(row);
      const raw = record[col.column.name];
      if (col.column.type === 'number') return raw === null || raw === undefined ? null : String(raw);
      if (col.column.type === 'time') return raw === null || raw === undefined ? 'No time' : isoTime(Number(raw), false);
      return raw === null || raw === undefined ? missing : raw === '' ? 'empty text' : String(raw);
    });
    lines.push(csvLine(values, numeric));
  }
  return `\uFEFF${lines.join('')}`;
}

/** What typing in a column's cell does to the table's filters. */
export function applyLocalCell(filters: string, column: LocalColumn, text: string, schema: Schema): Applied {
  let filter: ColumnFilter | null;
  try {
    filter = column.type === 'time' ? timeFilter(text) : parseCell(text, column.type === 'number');
  } catch (problem) {
    if (problem instanceof CellError) return { problem: problem.message };
    throw problem;
  }
  return applyFilter(filters, column.name, filter, schema);
}

export function localCellText(filters: string, column: LocalColumn): string {
  const state = columnState(filters, column.name);
  if (column.type !== 'time' || state.kind !== 'filter' || state.filter.op !== 'compare') return cellText(state, column.type !== 'text');
  const filter = state.filter;
  return `${filter.negate ? '!' : ''}${filter.bounds.map((bound) => `${bound.op}${dateText(Number(bound.value))}`).join(' ')}`;
}

/** The ORDER BY for a table: the chosen column, missing values last, then the table's own order as ties. */
export function sortClause(sort: LocalSort | null, ties: string[]): string {
  const first = sort ? [`${ident(sort.column)} ${sort.desc ? 'DESC' : 'ASC'} NULLS LAST`] : [];
  return [...first, ...ties].join(', ');
}

export function formatLocalCell<T extends object>(row: T, column: TableColumn<T>, missing = ''): string {
  if (column.show) return column.show(row);
  const raw = (row as Record<string, unknown>)[column.column.name];
  if (column.column.type === 'number') return raw === null || raw === undefined ? '' : formatCount(Number(raw));
  if (column.column.type === 'time') return raw === null || raw === undefined ? 'No time' : isoTime(Number(raw), false);
  return raw === null || raw === undefined ? missing : raw === '' ? 'empty text' : String(raw);
}
