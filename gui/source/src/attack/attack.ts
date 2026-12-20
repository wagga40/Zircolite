import { DETECTIONS_PREDICATE } from '../state/where';
import { CATALOG, isActive, replacement, subTechniques, tacticTechniques, type Technique } from './catalog';

function matched(where: string): string {
  return `WITH m AS (SELECT _zl_uid FROM events WHERE ${where})`;
}

/**
 * Events detected under each technique tag, counted as technique:<id> counts
 * them: an event once per ID, and a parent ID once more for its
 * sub-techniques' events, so T1059 holds every event of T1059 and T1059.*.
 */
export function techniqueCountsSql(where: string): string {
  return (
    `${matched(where)}, t AS (SELECT DISTINCT h._zl_uid, x.t FROM hits h JOIN m ON m._zl_uid = h._zl_uid ` +
    'JOIN (SELECT rule_idx, unnest(techniques) AS t FROM rules) x ON x.rule_idx = h.rule_idx) ' +
    'SELECT id, count(DISTINCT _zl_uid)::DOUBLE AS events FROM (SELECT t AS id, _zl_uid FROM t ' +
    "UNION ALL SELECT split_part(t, '.', 1) AS id, _zl_uid FROM t WHERE contains(t, '.')) GROUP BY id"
  );
}

/** Every technique tag the package's rules carry, whatever the filters. */
export const STORED_TECHNIQUES_SQL = 'SELECT DISTINCT unnest(techniques) AS id FROM rules ORDER BY id';

export type MatrixMode = 'detected' | 'full';

export interface Cell {
  id: string;
  name: string;
  events: number;
  /** sqrt(events / busiest), so a single event still shows beside thousands. */
  share: number;
  subs: Cell[];
}

export interface Column {
  tactic: string;
  id: string;
  name: string;
  cells: Cell[];
}

/**
 * The heat of a cell with events, for the ATT&CK matrix, its heatmap and the
 * Overview's tactic strip; none for an empty one, which stays plain. The
 * hottest fill, 46% signal, keeps --ink at 4.89:1 in the dark theme, where
 * the signal is light, so text on a heated cell is written in --ink.
 */
export function heatInk(share: number): string | undefined {
  return share > 0 ? `color-mix(in srgb, var(--signal) ${Math.round(16 + 30 * Math.min(1, share))}%, var(--panel))` : undefined;
}

/**
 * One column per tactic, in ATT&CK's order. A technique sits under every
 * tactic ATT&CK puts it under, with the same count in each, as the ATT&CK
 * Navigator shows it.
 */
export function matrix(counts: ReadonlyMap<string, number>, mode: MatrixMode): Column[] {
  const busiest = Math.max(0, ...CATALOG.techniques.map((t) => counts.get(t.id) ?? 0));
  const order = (a: Cell, b: Cell) =>
    mode === 'detected' ? b.events - a.events || a.name.localeCompare(b.name, 'en') : a.name.localeCompare(b.name, 'en');
  const keep = (cell: Cell) => mode === 'full' || cell.events > 0;
  const cell = (t: Technique, tactic: string, subs: Cell[]): Cell => {
    const events = counts.get(t.id) ?? 0;
    return { id: t.id, name: t.name, events, share: busiest > 0 ? Math.sqrt(events / busiest) : 0, subs };
  };
  return CATALOG.tactics.map((tactic) => {
    const cells = tacticTechniques(tactic.shortname)
      .map((t) => {
        const subs = subTechniques(t.id)
          .filter((s) => s.tactics.includes(tactic.shortname))
          .map((s) => cell(s, tactic.shortname, []))
          .filter(keep)
          .sort(order);
        return cell(t, tactic.shortname, subs);
      })
      .filter(keep)
      .sort(order);
    return { tactic: tactic.shortname, id: tactic.id, name: tactic.name, cells };
  });
}

/** Detected techniques, counted once each, sub-techniques within their parent. */
export function detectedTechniques(counts: ReadonlyMap<string, number>): number {
  return CATALOG.techniques.filter((t) => !t.id.includes('.') && (counts.get(t.id) ?? 0) > 0).length;
}

export interface Unlisted {
  id: string;
  events: number;
  replacement: Technique | null;
  status: 'revoked' | 'retired' | 'unknown';
}

/**
 * Tags the catalogue holds no active technique for, with their events under
 * the filters: a rule written before ATT&CK revoked its technique still
 * detects, and its events must not vanish from the view.
 */
export function unlisted(stored: readonly string[], counts: ReadonlyMap<string, number>): Unlisted[] {
  return [...new Set(stored)]
    .filter((id) => !isActive(id))
    .map((id): Unlisted => {
      const next = replacement(id) ?? null;
      const status = next ? 'revoked' : CATALOG.deprecated.includes(id) ? 'retired' : 'unknown';
      return { id, events: counts.get(id) ?? 0, replacement: next, status };
    })
    .filter((u) => u.events > 0)
    .sort((a, b) => b.events - a.events || a.id.localeCompare(b.id));
}

export const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'] as const;

/**
 * Events with detections by UTC weekday (1 is Monday) and hour; events without a time cannot be placed.
 * "With detections" is Detections only's own predicate, which a cell's click adds.
 */
export function heatmapSql(where: string, fromExplore = false): string {
  return (
    `SELECT isodow(_zl_time)::INTEGER AS day, hour(_zl_time)::INTEGER AS hour, count(*)::DOUBLE AS events FROM ${fromExplore ? 'explore' : 'events'} ` +
    `WHERE (${where}) AND (${DETECTIONS_PREDICATE}) AND _zl_time IS NOT NULL GROUP BY ALL`
  );
}

export interface HeatCell {
  day: number;
  hour: number;
  events: number;
  share: number;
}

export function heatmap(rows: { day: number; hour: number; events: number }[]): { cells: HeatCell[][]; busiest: number } {
  const counts = new Map(rows.map((r) => [`${r.day}:${r.hour}`, r.events]));
  const busiest = Math.max(0, ...rows.map((r) => r.events));
  const cells = WEEKDAYS.map((_, i) =>
    Array.from({ length: 24 }, (_, hour): HeatCell => {
      const events = counts.get(`${i + 1}:${hour}`) ?? 0;
      return { day: i + 1, hour, events, share: busiest > 0 ? Math.sqrt(events / busiest) : 0 };
    }));
  return { cells, busiest };
}

/** The search that, with Detections only, lists exactly a heatmap cell's events. */
export function heatTerm(day: number, hour: number): string {
  return `weekday:${WEEKDAYS[day - 1].slice(0, 3).toLowerCase()} hour:${hour}`;
}

export interface NavigatorTechniqueEntry {
  techniqueID: string;
  tactic: string;
  score: number;
  color: string;
  comment: string;
  enabled: boolean;
}

export interface NavigatorLayerMeta {
  name?: string;
  description?: string;
  filter?: string;
}

export interface NavigatorLayer {
  name: string;
  versions: { attack: string; navigator: string; layer: string };
  domain: 'enterprise-attack';
  description: string;
  sorting: 3;
  techniques: NavigatorTechniqueEntry[];
  gradient: { colors: string[]; minValue: number; maxValue: number };
  legendItems: { label: string; color: string }[];
}

/**
 * Build a MITRE ATT&CK Navigator v4.5 layer JSON object from active technique
 * event counts, mirroring Zircolite CLI's exportForAttackNavigator template.
 */
export function navigatorLayer(counts: ReadonlyMap<string, number>, meta: NavigatorLayerMeta = {}): NavigatorLayer {
  const entries: NavigatorTechniqueEntry[] = [];
  let maxScore = 0;
  for (const tech of CATALOG.techniques) {
    const score = counts.get(tech.id) ?? 0;
    if (score <= 0) continue;
    if (score > maxScore) maxScore = score;
    const comment = `${score} detected ${score === 1 ? 'event' : 'events'}`;
    for (const tactic of tech.tactics) {
      entries.push({ techniqueID: tech.id, tactic, score, color: '', comment, enabled: true });
    }
  }
  entries.sort((a, b) => b.score - a.score || a.techniqueID.localeCompare(b.techniqueID) || a.tactic.localeCompare(b.tactic));
  const attackVersion = CATALOG.version.replace(/^v/i, '').split('.')[0] || CATALOG.version;
  const filterNote = meta.filter?.trim() ? ` (filter: ${meta.filter.trim()})` : '';
  const max = Math.max(1, maxScore);
  return {
    name: meta.name ?? 'Zircolite Detected ATT&CK Techniques',
    versions: { attack: attackVersion, navigator: '4.9.1', layer: '4.5' },
    domain: 'enterprise-attack',
    description: meta.description ?? `ATT&CK techniques detected in Zircolite Viewer${filterNote}, scored by detected event count.`,
    sorting: 3,
    techniques: entries,
    gradient: { colors: ['#ffe766ff', '#ff6666ff'], minValue: 0, maxValue: max },
    legendItems: [
      { label: 'Low event count', color: '#ffe766ff' },
      { label: 'High event count', color: '#ff6666ff' },
    ],
  };
}
