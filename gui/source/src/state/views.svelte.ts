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
}

export interface AttackViewState {
  mode: MatrixMode;
  open: string[];
  search: string;
}

function defaultEntities(): EntitiesViewState {
  return { kind: 'hosts', filters: '', sort: null };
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
  return { showEmpty: false, expanded: [], localSearch: '', levelFilter: '', sortBy: 'level' };
}

function defaultAttack(): AttackViewState {
  return { mode: 'detected', open: [], search: '' };
}

/** Local UI state kept while moving between views, matching `stackChoice` and `sqlDraft`. */
export const entitiesState = $state<EntitiesViewState>(defaultEntities());
export const logonsState = $state<LogonsViewState>(defaultLogons());
export const detectionsState = $state<DetectionsViewState>(defaultDetections());
export const attackState = $state<AttackViewState>(defaultAttack());

export function resetViewStates(): void {
  Object.assign(entitiesState, defaultEntities());
  Object.assign(logonsState, defaultLogons());
  Object.assign(detectionsState, defaultDetections());
  Object.assign(attackState, defaultAttack());
}
