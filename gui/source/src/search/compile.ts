import { LEVELS } from '../engine/levels';
import type { Field, Schema } from '../engine/schema';
import { escapeClause, ident, likeEscape, str } from '../engine/sql';
import { textContainsPredicate, textPredicate } from '../engine/textMatches';
import type { Node } from './parse';
import { findShortcut, SHORTCUTS } from './shortcuts';
import { SearchError } from './tokens';

type Term = Extract<Node, { kind: 'term' }>;

const NUMBER = /^-?\d+(\.\d+)?$/;
/** Event ids one uids: term holds; a link carrying more would outgrow what browsers keep in a URL. */
export const UIDS_LIMIT = 1000;
const HIT_RULES = 'SELECT h._zl_uid FROM hits h JOIN rules r ON r.rule_idx = h.rule_idx';
// Zircolite stores tactics hyphenated, and maps the retired Defense Evasion to Stealth.
const TACTIC_ALIASES: Record<string, string> = { 'defense-evasion': 'stealth' };

export interface CompileOptions {
  textIndex?: boolean;
  /**
   * Write a field match that starts with a wildcard as a set of events, which
   * the scheduler answers once into a table: such a match scans the whole
   * column, and the list, the strip and the counts would each scan it again.
   */
  matches?: boolean;
}

export function compile(tree: Node | null, schema: Schema, options: CompileOptions = {}): string {
  return tree === null ? 'TRUE' : node(tree, schema, options);
}

function node(n: Node, schema: Schema, options: CompileOptions): string {
  switch (n.kind) {
    case 'and':
      return `(${n.items.map((item) => node(item, schema, options)).join(' AND ')})`;
    case 'or':
      return `(${n.items.map((item) => node(item, schema, options)).join(' OR ')})`;
    case 'not':
      // A missing field compares as NULL, and NOT NULL would drop the very
      // events a negation is meant to keep.
      return `NOT coalesce(${node(n.item, schema, options)}, FALSE)`;
    case 'term':
      return term(n, schema, options);
  }
}

function term(t: Term, schema: Schema, options: CompileOptions): string {
  if (t.field === null) return fullText(t, schema, options);
  const shortcut = t.fieldQuoted ? undefined : findShortcut(t.field);
  if (shortcut) return SHORTCUT_COMPILERS[shortcut.name](t, schema, options);
  const field = schema.find(t.field);
  if (!field) {
    const near = schema.suggest(t.field);
    throw new SearchError(`No field named ${t.field}${near.length ? `; did you mean ${near.join(', ')}?` : ''}`, t.start, t.end);
  }
  return fieldMatch(field, t, options);
}

function exactOnly(t: Term): void {
  if (t.op !== '=') throw new SearchError(`${t.field}: matches exactly; only level and hour compare with ${t.op}`, t.start, t.end);
}

function pattern(t: Term, contains: boolean): string {
  const escaped = likeEscape(t.value);
  const body = `${t.starBefore ? '%' : ''}${t.quoted ? escaped : escaped.replaceAll('*', '%')}${t.starAfter ? '%' : ''}`;
  return str(contains ? `%${body}%` : body);
}

function starred(t: Term): boolean {
  return t.starBefore === true || t.starAfter === true;
}

/** Shortcuts that name one thing take no wildcard; a * beside quotes would otherwise be dropped unseen. */
function oneOnly(t: Term, name: string, thing: string): void {
  if (starred(t)) throw new SearchError(`${name}: matches one ${thing} exactly; a * does not apply to it`, t.start, t.end);
}

function singleSegment(t: Term): { lit: string; before: boolean; after: boolean } | null {
  if (t.quoted) return { lit: t.value, before: Boolean(t.starBefore), after: Boolean(t.starAfter) };
  let value = t.value;
  const before = Boolean(t.starBefore) || value.startsWith('*');
  if (value.startsWith('*')) value = value.slice(1);
  const after = Boolean(t.starAfter) || value.endsWith('*');
  if (value.endsWith('*')) value = value.slice(0, -1);
  if (value.includes('*')) return null;
  return { lit: value, before, after };
}

function fieldMatch(field: Field, t: Term, options: CompileOptions = {}): string {
  const column = ident(field.name);
  const numeric = field.type !== 'VARCHAR';
  if (t.op !== '=') {
    if (starred(t)) throw new SearchError(`${t.op} compares numbers, and a * does not compare`, t.start, t.end);
    if (!numeric) throw new SearchError(`${t.op} compares numbers, and ${field.name} holds text`, t.start, t.end);
    if (!NUMBER.test(t.value)) throw new SearchError(`${t.op} compares numbers; ${field.name} needs a number, not "${t.value}"`, t.start, t.end);
    return `${column} ${t.op} ${t.value}`;
  }
  if (numeric && NUMBER.test(t.value) && !starred(t)) return `${column} = ${t.value}`;
  const text = numeric ? `CAST(${column} AS VARCHAR)` : column;
  const seg = singleSegment(t);
  if (seg && /[\\%_]/.test(seg.lit)) {
    const rhs = `lower(${str(seg.lit)})`;
    const predicate = seg.before && seg.after
      ? `contains(lower(${text}), ${rhs})`
      : seg.before
        ? `suffix(lower(${text}), ${rhs})`
        : seg.after
          ? `prefix(lower(${text}), ${rhs})`
          : `lower(${text}) = ${rhs}`;
    return options.matches && seg.before ? `_zl_uid IN (SELECT _zl_uid FROM events WHERE ${predicate})` : predicate;
  }
  const literal = pattern(t, false);
  const predicate = `${text} ILIKE ${literal}${escapeClause(literal)}`;
  return options.matches && literal.startsWith("'%") ? `_zl_uid IN (SELECT _zl_uid FROM events WHERE ${predicate})` : predicate;
}

function fullText(t: Term, schema: Schema, options: CompileOptions): string {
  if (schema.fields.length === 0) return 'FALSE';
  if (options.textIndex) {
    // The index holds each event's values lowercased and joined by chr(31), as the scan below joins them,
    // so a pattern matches there exactly when it matches here.
    if (t.quoted || !t.value.includes('*')) return textContainsPredicate(`lower(${str(t.value)})`);
    return textPredicate(`lower(${pattern(t, true)})`);
  }
  // chr(31) separates the fields, so a quoted phrase cannot match across two of them; an unquoted * still can.
  const all = schema.fields.map((field) => ident(field.name)).join(', ');
  const literal = pattern(t, true);
  return `concat_ws(chr(31), ${all}) ILIKE ${literal}${escapeClause(literal)}`;
}

/**
 * The tactics a term names, from the package's list. A name the rules never
 * carry would match nothing without a word of why, so it is refused instead.
 */
function tacticNames(t: Term, tactics: readonly string[]): string[] {
  if (tactics.length === 0) throw new SearchError('This package lists no ATT&CK tactics', t.start, t.end);
  const known = `tactics are: ${tactics.join(', ')}`;
  const name = t.value.trim().toLowerCase().replace(/[\s_]+/g, '-');
  const wanted = `${t.starBefore ? '*' : ''}${name}${t.starAfter ? '*' : ''}`;
  if ((!t.quoted || starred(t)) && wanted.includes('*')) {
    const pattern = new RegExp(`^${wanted.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`);
    const found = tactics.filter((tactic) => pattern.test(tactic));
    if (found.length === 0) throw new SearchError(`No tactic matches ${t.value}; ${known}`, t.start, t.end);
    return found;
  }
  const tactic = TACTIC_ALIASES[wanted] ?? wanted;
  if (!tactics.includes(tactic)) throw new SearchError(`No tactic named ${t.value}; ${known}`, t.start, t.end);
  return [tactic];
}

function anyField(names: readonly string[], label: string) {
  return (t: Term, schema: Schema, options: CompileOptions): string => {
    const found = new Map<string, Field>();
    for (const name of names) {
      const field = schema.find(name);
      if (field) found.set(field.key, field);
    }
    if (found.size === 0) throw new SearchError(`This package has no ${label} field (looked for ${names.join(', ')})`, t.start, t.end);
    return `(${[...found.values()].map((field) => fieldMatch(field, t, options)).join(' OR ')})`;
  };
}

const WEEKDAY_NAMES = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];

function weekdayNumber(value: string): number | null {
  const text = value.trim().toLowerCase();
  if (/^[1-7]$/.test(text)) return Number(text);
  const i = WEEKDAY_NAMES.findIndex((name) => name === text || name.slice(0, 3) === text);
  return i < 0 ? null : i + 1;
}

const SHORTCUT_COMPILERS: Record<string, (t: Term, schema: Schema, options: CompileOptions) => string> = {
  rule: (t) => {
    exactOnly(t);
    const p = pattern(t, false);
    return `_zl_uid IN (${HIT_RULES} WHERE r.title ILIKE ${p}${escapeClause(p)} OR r.id ILIKE ${p}${escapeClause(p)})`;
  },
  rulekey: (t) => {
    exactOnly(t);
    oneOnly(t, 'rulekey', 'key');
    return `_zl_uid IN (${HIT_RULES} WHERE r.key = ${str(t.value)})`;
  },
  level: (t) => {
    oneOnly(t, 'level', 'level');
    const rank = LEVELS.indexOf(t.value.toLowerCase() as (typeof LEVELS)[number]);
    if (rank < 0) throw new SearchError(`level is one of ${LEVELS.join(', ')}`, t.start, t.end);
    return `_zl_uid IN (SELECT _zl_uid FROM event_levels WHERE _zl_lvl ${t.op} ${rank})`;
  },
  tactic: (t, schema) => {
    exactOnly(t);
    const names = tacticNames(t, schema.tactics);
    const test = names.length === 1 ? `list_contains(r.tactics, ${str(names[0])})` : `list_has_any(r.tactics, [${names.map(str).join(', ')}])`;
    return `_zl_uid IN (${HIT_RULES} WHERE ${test})`;
  },
  weekday: (t) => {
    exactOnly(t);
    oneOnly(t, 'weekday', 'weekday');
    const day = weekdayNumber(t.value);
    if (day === null) throw new SearchError('weekday is monday to sunday, mon to sun, or 1 (Monday) to 7 (Sunday)', t.start, t.end);
    return `isodow(_zl_time) = ${day}`;
  },
  hour: (t) => {
    oneOnly(t, 'hour', 'hour');
    if (!/^\d{1,2}$/.test(t.value) || Number(t.value) > 23) throw new SearchError('hour is a whole hour from 0 to 23, in UTC', t.start, t.end);
    return `hour(_zl_time) ${t.op} ${Number(t.value)}`;
  },
  technique: (t) => {
    exactOnly(t);
    oneOnly(t, 'technique', 'technique');
    const id = t.value.toUpperCase();
    if (!/^T\d{4}(\.\d{3})?$/.test(id)) throw new SearchError('A technique looks like T1234 or T1234.001', t.start, t.end);
    return `_zl_uid IN (SELECT h._zl_uid FROM hits h JOIN (SELECT rule_idx, unnest(techniques) AS t FROM rules) r ` +
      `ON r.rule_idx = h.rule_idx WHERE r.t = ${str(id)} OR r.t LIKE ${str(`${id}.%`)})`;
  },
  uids: (t) => {
    exactOnly(t);
    oneOnly(t, 'uids', 'list of ids');
    const ids = t.value.split(',');
    if (!ids.every((id) => /^\d+$/.test(id) && Number.isSafeInteger(Number(id)))) {
      throw new SearchError('uids: takes event ids, whole numbers separated by commas', t.start, t.end);
    }
    if (ids.length > UIDS_LIMIT) throw new SearchError('uids: takes at most 1,000 event ids', t.start, t.end);
    return `_zl_uid IN (${[...new Set(ids.map(Number))].join(', ')})`;
  },
  host: anyField(SHORTCUTS.find((s) => s.name === 'host')?.fields ?? [], 'host'),
  user: anyField(SHORTCUTS.find((s) => s.name === 'user')?.fields ?? [], 'user'),
};

// A shortcut listed for help but not compiled would fail only when typed.
for (const shortcut of SHORTCUTS) {
  if (!(shortcut.name in SHORTCUT_COMPILERS)) throw new Error(`shortcut ${shortcut.name} has no compiler`);
}
