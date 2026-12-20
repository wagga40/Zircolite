import type { MatrixMode } from '../attack/attack';
import type { EntityKindName } from '../entities/entities';
import type { LocalSort } from '../ui/localFilters';

export type DetectionsSort = 'level' | 'events' | 'title';

export interface LogonSectionState {
  filters: string;
  sort: LocalSort | null;
}

export interface EntitiesViewState {
  kind: EntityKindName;
  filters: string;
  sort: LocalSort | null;
  byKind: Partial<Record<EntityKindName, { filters: string; sort: LocalSort | null }>>;
}

export interface LogonsViewState {
  remoteOnly: boolean;
  hideMachines: boolean;
  collapsed: Record<string, boolean>;
  lateral: LogonSectionState;
  logons: LogonSectionState;
  explicit: LogonSectionState;
  rdp: LogonSectionState;
  sessions: LogonSectionState;
}

export interface DetectionsViewState {
  showEmpty: boolean;
  expanded: string[];
  localSearch: string;
  levelFilter: string;
  sortBy: DetectionsSort;
  correlationsOnly: boolean;
}

export interface AttackViewState {
  mode: MatrixMode;
  open: string[];
  search: string;
}

function defaultEntities(): EntitiesViewState {
  return { kind: 'hosts', filters: '', sort: null, byKind: {} };
}

function defaultSection(): LogonSectionState {
  return { filters: '', sort: null };
}

function defaultLogons(): LogonsViewState {
  return {
    remoteOnly: false,
    hideMachines: false,
    collapsed: {},
    lateral: defaultSection(),
    logons: defaultSection(),
    explicit: defaultSection(),
    rdp: defaultSection(),
    sessions: defaultSection(),
  };
}

function defaultDetections(): DetectionsViewState {
  return { showEmpty: false, expanded: [], localSearch: '', levelFilter: '', sortBy: 'level', correlationsOnly: false };
}

function defaultAttack(): AttackViewState {
  return { mode: 'detected', open: [], search: '' };
}

/** Local UI state kept while moving between views, matching `stackChoice` and `sqlDraft`. */
export const entitiesState = $state<EntitiesViewState>(defaultEntities());
export const logonsState = $state<LogonsViewState>(defaultLogons());
export const detectionsState = $state<DetectionsViewState>(defaultDetections());
export const attackState = $state<AttackViewState>(defaultAttack());

/** Switch entity kind while isolating each kind's own column filters and sort. */
export function setEntityKind(next: EntityKindName): void {
  if (entitiesState.kind === next) return;
  entitiesState.byKind[entitiesState.kind] = { filters: entitiesState.filters, sort: entitiesState.sort };
  const saved = entitiesState.byKind[next];
  entitiesState.kind = next;
  entitiesState.filters = saved?.filters ?? '';
  entitiesState.sort = saved?.sort ?? null;
}

export function resetViewStates(): void {
  Object.assign(entitiesState, defaultEntities());
  Object.assign(logonsState, defaultLogons());
  Object.assign(detectionsState, defaultDetections());
  Object.assign(attackState, defaultAttack());
}
