import type { Db } from '../engine/db';
import { type LocalColumn, type LocalSort, localSchema } from '../ui/localFilters';
import { Panel } from '../ui/panel.svelte';

export interface TableFilterState {
  filters: string;
  sort: LocalSort | null;
}

/** One table of the view: its own column filters and order, and its rows for the question they answer. */
export class LogonTable<Row> {
  private readonly ownStore = $state<TableFilterState>({ filters: '', sort: null });
  private readonly store: TableFilterState;
  readonly list = new Panel<{ asked: string; rows: Row[] }>();
  readonly schema;
  /** The query the rows on screen must answer. */
  asked = $state('');
  /** The package lacks the fields this table needs, so it is never asked. */
  unavailable = $state(false);

  constructor(columns: LocalColumn[], store?: TableFilterState) {
    this.schema = localSchema(columns);
    this.store = store ?? this.ownStore;
  }

  get filters(): string {
    return this.store.filters;
  }

  set filters(value: string) {
    this.store.filters = value;
  }

  get sort(): LocalSort | null {
    return this.store.sort;
  }

  set sort(value: LocalSort | null) {
    this.store.sort = value;
  }

  get answer(): { asked: string; rows: Row[] } | null {
    return this.list.slot.data?.asked === this.asked ? this.list.slot.data : null;
  }

  load(db: Db, lane: string, sql: string | null): void {
    this.asked = sql ?? '';
    this.unavailable = sql === null;
    if (sql === null) return;
    this.list.load(async () => ({ asked: sql, rows: await db.rows<Row>(sql, { lane }) }));
  }
}
