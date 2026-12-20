import type { Field } from '../engine/schema';
import { asciiLower, escapeClause, ident, likeEscape, str } from '../engine/sql';

export function suggestValuesSql(field: Field, prefix: string, limit = 8): string {
  const column = ident(field.name);
  if (field.type === 'VARCHAR') {
    if (prefix === '') return `SELECT DISTINCT ${column} AS v FROM events WHERE ${column} IS NOT NULL ORDER BY v LIMIT ${limit}`;
    if (/[\\_%]/.test(prefix)) {
      return `SELECT DISTINCT ${column} AS v FROM events WHERE prefix(lower(${column}), lower(${str(prefix)})) ORDER BY v LIMIT ${limit}`;
    }
    return `SELECT DISTINCT ${column} AS v FROM events WHERE ${column} ILIKE ${str(`${prefix}%`)} ORDER BY v LIMIT ${limit}`;
  }
  const distinct = `SELECT DISTINCT ${column} AS k FROM events WHERE ${column} IS NOT NULL`;
  if (prefix === '') return `SELECT CAST(k AS VARCHAR) AS v FROM (${distinct}) ORDER BY v LIMIT ${limit}`;
  const text = 'CAST(k AS VARCHAR)';
  const match = /[\\_%]/.test(prefix)
    ? `prefix(lower(${text}), lower(${str(prefix)}))`
    : `${text} ILIKE ${str(`${prefix}%`)}`;
  return `SELECT ${text} AS v FROM (${distinct}) WHERE ${match} ORDER BY v LIMIT ${limit}`;
}

/**
 * A field's most common values in the results, with how many results carry
 * the field at all. Text values group ignoring case, as the search compares
 * them; numeric values group natively and cast only after aggregation.
 */
export function topValuesSql(field: Field, where: string, limit = 10): string {
  const column = ident(field.name);
  if (field.type !== 'VARCHAR') {
    return (
      `WITH g AS (SELECT ${column} AS k, count(*)::DOUBLE AS n FROM events WHERE ${column} IS NOT NULL AND (${where}) GROUP BY ${column}) ` +
      `SELECT CAST(k AS VARCHAR) AS v, n, 1::DOUBLE AS spellings, sum(n) OVER ()::DOUBLE AS total FROM g ORDER BY n DESC, v LIMIT ${limit}`
    );
  }
  return (
    `WITH f AS (SELECT ${column} AS v FROM events WHERE ${column} IS NOT NULL AND (${where})), ` +
    'g AS (SELECT min(v) AS v, count(*)::DOUBLE AS n, count(DISTINCT v)::DOUBLE AS spellings FROM f GROUP BY lower(v)) ' +
    `SELECT v, n, spellings, sum(n) OVER ()::DOUBLE AS total FROM g ORDER BY n DESC, v LIMIT ${limit}`
  );
}

export interface ValueOptions {
  /** Most common first, or rarest first: the least frequent values are where unusual activity hides. */
  order?: 'common' | 'rare';
  /** Only values containing this text, in any case. */
  search?: string;
  limit?: number;
}

/**
 * A column's values for its menu: grouped ignoring case as the search
 * compares them (or natively for numeric columns), with how many distinct
 * values and results there are in all, so the menu can say how much of the list it shows.
 */
export function columnValuesSql(field: Field, where: string, options: ValueOptions = {}): string {
  const column = ident(field.name);
  const { order = 'common', search = '', limit = 100 } = options;
  const literal = str(`%${likeEscape(search)}%`);
  const matching = search ? ` WHERE v ILIKE ${literal}${escapeClause(literal)}` : '';
  const tail = `SELECT v, n, spellings, count(*) OVER ()::DOUBLE AS distinct, sum(n) OVER ()::DOUBLE AS total FROM g${matching} ` +
    `ORDER BY n ${order === 'rare' ? 'ASC' : 'DESC'}, lower(v), v LIMIT ${limit}`;
  if (field.type !== 'VARCHAR') {
    return (
      `WITH g0 AS (SELECT ${column} AS k, count(*)::DOUBLE AS n FROM events WHERE ${column} IS NOT NULL AND (${where}) GROUP BY ${column}), ` +
      `g AS (SELECT CAST(k AS VARCHAR) AS v, n, 1::DOUBLE AS spellings FROM g0) ${tail}`
    );
  }
  return (
    `WITH f AS (SELECT ${column} AS v FROM events WHERE ${column} IS NOT NULL AND (${where})), ` +
    `g AS (SELECT min(v) AS v, count(*)::DOUBLE AS n, count(DISTINCT v)::DOUBLE AS spellings FROM f GROUP BY lower(v)) ${tail}`
  );
}

/** How a value reads in the list and in button labels, so the two never differ. */
export function valueLabel(value: string): string {
  return value === '' ? 'empty text' : value;
}

/** A share as a whole percent that never rounds a few events to 0% or most of them to 100%. */
export function percent(part: number, whole: number): string {
  if (whole <= 0 || part <= 0) return '0%';
  if (part >= whole) return '100%';
  const value = (part / whole) * 100;
  if (value < 1) return '<1%';
  if (value > 99) return '>99%';
  return `${Math.round(value)}%`;
}

export function filterFields(fields: Field[], text: string, shown: string[]): Field[] {
  const wanted = asciiLower(text.trim());
  const order = new Map(shown.map((name, i) => [asciiLower(name), i]));
  return fields
    .filter((field) => field.key.includes(wanted))
    .sort((a, b) => {
      const ai = order.get(a.key) ?? Infinity;
      const bi = order.get(b.key) ?? Infinity;
      if (ai !== bi) return ai - bi;
      return b.count - a.count || a.name.localeCompare(b.name, 'en');
    });
}
