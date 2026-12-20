import { tacticName } from '../attack/catalog';
import { levelLabel } from '../detections/rules';
import { LEVELS } from '../engine/levels';
import type { Field, Schema } from '../engine/schema';
import { findShortcut } from '../search/shortcuts';

function matched(where: string): string {
  return `WITH m AS (SELECT _zl_uid FROM events WHERE ${where})`;
}

/** Filtered events by their highest detection level: each event in exactly one tile. */
export function tileEventsSql(where: string): string {
  return `${matched(where)} SELECT l._zl_lvl::INTEGER AS rank, count(*)::DOUBLE AS events FROM m JOIN event_levels l ON l._zl_uid = m._zl_uid GROUP BY l._zl_lvl ORDER BY rank`;
}

/** Rule keys with a filtered event, by the highest level among each key's entries. */
export function tileRulesSql(where: string): string {
  return (
    `${matched(where)}, k AS (SELECT key, max(level_rank) AS rank FROM rules GROUP BY key) ` +
    'SELECT k.rank::INTEGER AS rank, count(DISTINCT r.key)::DOUBLE AS rules FROM rules r JOIN k ON k.key = r.key ' +
    'JOIN hits h ON h.rule_idx = r.rule_idx JOIN m ON m._zl_uid = h._zl_uid GROUP BY k.rank ORDER BY rank'
  );
}

export interface Tile {
  rank: number;
  level: string;
  label: string;
  /** The search that lists exactly the tile's events. */
  term: string;
  events: number;
  rules: number;
}

/**
 * One tile per Sigma level, critical first, and an Unknown level tile when some events are detected
 * only by rules whose level is none of Sigma's (rank -1): without it the tiles would not add up.
 */
export function tiles(events: { rank: number; events: number }[], rules: { rank: number; rules: number }[]): Tile[] {
  const byEvents = new Map(events.map((row) => [row.rank, row.events]));
  const byRules = new Map(rules.map((row) => [row.rank, row.rules]));
  const tile = (rank: number, level: string, term: string): Tile =>
    ({ rank, level, label: levelLabel(rank), term, events: byEvents.get(rank) ?? 0, rules: byRules.get(rank) ?? 0 });
  const known = LEVELS.map((level, rank) => tile(rank, level, `level:${level}`)).reverse();
  // Below informational there is only the unknown rank.
  return byEvents.get(-1) ? [...known, tile(-1, 'unknown', 'level:<informational')] : known;
}

export function tacticsSql(where: string): string {
  return (
    `${matched(where)} SELECT x.tactic, count(DISTINCT h._zl_uid)::DOUBLE AS events FROM hits h ` +
    'JOIN m ON m._zl_uid = h._zl_uid JOIN (SELECT rule_idx, unnest(tactics) AS tactic FROM rules) x ON x.rule_idx = h.rule_idx ' +
    'GROUP BY x.tactic'
  );
}

export interface TacticCell {
  tactic: string;
  label: string;
  events: number;
  /** sqrt(events / busiest), so a single hit is still visible beside thousands. */
  share: number;
}

// The cells come from manifest.tactics, the list the rules' tactics are written from, so no counted tactic goes unlisted.
export function tacticCells(tactics: string[], rows: { tactic: string; events: number }[]): TacticCell[] {
  const counts = new Map(rows.map((row) => [row.tactic, row.events]));
  const busiest = Math.max(0, ...rows.map((row) => row.events));
  return tactics.map((tactic) => {
    const events = counts.get(tactic) ?? 0;
    return { tactic, label: tacticName(tactic), events, share: busiest > 0 ? Math.sqrt(events / busiest) : 0 };
  });
}

export function topRulesSql(where: string, limit = 10): string {
  return (
    `${matched(where)} SELECT r.key, arg_min(r.title, r.rule_idx) AS title, max(r.level_rank)::INTEGER AS rank, ` +
    'count(DISTINCT m._zl_uid)::DOUBLE AS events FROM rules r JOIN hits h ON h.rule_idx = r.rule_idx ' +
    `JOIN m ON m._zl_uid = h._zl_uid GROUP BY r.key ORDER BY events DESC, title LIMIT ${Math.max(1, Math.floor(limit))}`
  );
}

export interface TopRule {
  key: string;
  title: string;
  rank: number;
  events: number;
}

export interface OverviewPanelRow {
  panel: 'tile_events' | 'tile_rules' | 'tactics' | 'top_rules';
  rank: number | null;
  events: number;
  tactic: string | null;
  key: string | null;
  title: string | null;
}

export interface OverviewPanels {
  eventRows: { rank: number; events: number }[];
  ruleRows: { rank: number; rules: number }[];
  tacticRows: { tactic: string; events: number }[];
  topRules: TopRule[];
  total: number;
}

/**
 * Tile event counts, tile rule counts, tactic counts and top rules in a single
 * scan of `events WHERE ${where}`, reusing materialized `m` and `mh` CTEs.
 */
export function overviewPanelsSql(where: string, topLimit = 10): string {
  const limit = Math.max(1, Math.floor(topLimit));
  return (
    `WITH m AS MATERIALIZED (SELECT _zl_uid FROM events WHERE ${where}), ` +
    'mh AS MATERIALIZED (SELECT h._zl_uid, r.rule_idx, r.key, r.title, r.level_rank ' +
    'FROM m JOIN hits h ON h._zl_uid = m._zl_uid JOIN rules r ON r.rule_idx = h.rule_idx), ' +
    'k AS (SELECT key, max(level_rank) AS rank FROM rules GROUP BY key) ' +
    "SELECT 'tile_events' AS panel, l._zl_lvl::INTEGER AS rank, count(*)::DOUBLE AS events, NULL::VARCHAR AS tactic, NULL::VARCHAR AS key, NULL::VARCHAR AS title " +
    'FROM m JOIN event_levels l ON l._zl_uid = m._zl_uid GROUP BY l._zl_lvl ' +
    'UNION ALL ' +
    "SELECT 'tile_rules', k.rank::INTEGER, count(DISTINCT mh.key)::DOUBLE, NULL::VARCHAR, NULL::VARCHAR, NULL::VARCHAR " +
    'FROM mh JOIN k ON k.key = mh.key GROUP BY k.rank ' +
    'UNION ALL ' +
    "SELECT 'tactics', NULL::INTEGER, count(DISTINCT mh._zl_uid)::DOUBLE, x.tactic, NULL::VARCHAR, NULL::VARCHAR " +
    'FROM mh JOIN (SELECT rule_idx, unnest(tactics) AS tactic FROM rules) x ON x.rule_idx = mh.rule_idx GROUP BY x.tactic ' +
    'UNION ALL ' +
    "SELECT * FROM (SELECT 'top_rules' AS panel, max(mh.level_rank)::INTEGER AS rank, count(DISTINCT mh._zl_uid)::DOUBLE AS events, " +
    `NULL::VARCHAR AS tactic, mh.key, arg_min(mh.title, mh.rule_idx) AS title FROM mh GROUP BY mh.key ORDER BY events DESC, title LIMIT ${limit})`
  );
}

/** Split the unified overview query result back into each panel's rows and total detected events. */
export function splitOverviewPanels(rows: OverviewPanelRow[]): OverviewPanels {
  const eventRows: { rank: number; events: number }[] = [];
  const ruleRows: { rank: number; rules: number }[] = [];
  const tacticRows: { tactic: string; events: number }[] = [];
  const topRules: TopRule[] = [];
  for (const row of rows) {
    if (row.panel === 'tile_events' && row.rank !== null) eventRows.push({ rank: row.rank, events: row.events });
    else if (row.panel === 'tile_rules' && row.rank !== null) ruleRows.push({ rank: row.rank, rules: row.events });
    else if (row.panel === 'tactics' && row.tactic !== null) tacticRows.push({ tactic: row.tactic, events: row.events });
    else if (row.panel === 'top_rules' && row.key !== null && row.title !== null && row.rank !== null) {
      topRules.push({ key: row.key, title: row.title, rank: row.rank, events: row.events });
    }
  }
  eventRows.sort((a, b) => a.rank - b.rank);
  ruleRows.sort((a, b) => a.rank - b.rank);
  topRules.sort((a, b) => b.events - a.events || a.title.localeCompare(b.title));
  const total = eventRows.reduce((sum, r) => sum + r.events, 0);
  return { eventRows, ruleRows, tacticRows, topRules, total };
}

/** The first field the host: or user: shortcut would search that this package has. */
export function entityField(kind: 'host' | 'user', schema: Schema): Field | undefined {
  return (findShortcut(kind)?.fields ?? []).map((name) => schema.find(name)).find((field): field is Field => field !== undefined);
}
