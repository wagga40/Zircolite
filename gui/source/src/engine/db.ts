import type * as duckdb from '@duckdb/duckdb-wasm';
import type { Engine } from './boot';
import { type Activity, type QueryOptions, QueryScheduler, type Sender, Superseded } from './queries';
import { EVENT_LEVELS_SQL } from './sql';
import type { TextSource } from './textMatches';

// DuckDBDataProtocol.BROWSER_FILEREADER, kept literal so importing db.ts in Node does not pull in Worker globals.
const BROWSER_FILEREADER = 2 as duckdb.DuckDBDataProtocol;

export interface Db {
  /** Rows as plain objects. Pass cache: false when the text stays the same but the data changed (pages of view_ids). */
  rows<T = Record<string, unknown>>(sql: string, options?: QueryOptions): Promise<T[]>;
  exec(sql: string, options?: { lane?: string }): Promise<void>;
  /** Stop the queries of one lane, or with no lane every query of the page: Stop means the page, wherever it is pressed. */
  cancel(lane?: string): void;
  /** Make bytes readable to the engine under a file name, as the boot does for the tables. */
  register(name: string, bytes: Uint8Array): Promise<void>;
  /** Make a Blob readable to the engine under a file name without copying it into the WASM heap. */
  registerHandle?(name: string, blob: Blob): Promise<void>;
  /** The first bare-word query loads the full-text index and opens its view. */
  useTextIndex(source: TextSource): void;
  /**
   * A Db whose lanes are all named `name:lane`, for one view or panel. The page has one connection,
   * and a view that is gone would otherwise keep it busy with queries nobody will read.
   */
  scope(name: string): ScopedDb;
}

export interface ScopedDb extends Db {
  /** Stop every query of the scope, queued or running; later calls reject as superseded. */
  dispose(): void;
}

// A name holding the separator would put one scope's lanes, or one lane, under another scope's prefix.
// Encoding the # of the unnamed lanes (`prefix#n`) also keeps a named lane apart from them.
function segment(name: string): string {
  return name.replace(/[%:#]/g, (c) => encodeURIComponent(c));
}

function over(
  scheduler: QueryScheduler,
  register: Db['register'],
  registerHandle: Db['registerHandle'],
  prefix: string,
  alive: () => boolean,
): ScopedDb {
  let disposed = false;
  let unnamed = 0;
  const live = () => !disposed && alive();
  // A query without a lane supersedes nothing, but inside a scope it still needs one for dispose to reach it.
  const lane = (name: string | undefined) =>
    name !== undefined ? prefix + segment(name) : prefix ? `${prefix}#${++unnamed}` : undefined;
  return {
    rows: (sql, options = {}) => (live() ? scheduler.rows(sql, { ...options, lane: lane(options.lane) }) : Promise.reject(new Superseded())),
    exec: (sql, options = {}) => (live() ? scheduler.exec(sql, { lane: lane(options.lane) }) : Promise.reject(new Superseded())),
    cancel: (name) => (name === undefined ? scheduler.cancel() : scheduler.cancel(prefix + segment(name))),
    register,
    ...(registerHandle ? { registerHandle } : {}),
    useTextIndex: (source) => scheduler.useTextIndex(source),
    scope: (name) => over(scheduler, register, registerHandle, `${prefix}${segment(name)}:`, live),
    dispose: () => {
      disposed = true;
      if (prefix) scheduler.cancelPrefix(prefix);
    },
  };
}

/** onActivity: told whenever what the page waits for changes. */
export async function openDb(engine: Engine, options: { onActivity?: (activity: Activity) => void } = {}): Promise<Db> {
  // DuckDB-WASM's reader is typed against its own Arrow classes; the scheduler needs only toArray and toJSON.
  const scheduler = new QueryScheduler(engine.conn as unknown as Sender, { onActivity: options.onActivity });
  const registerHandle: Db['registerHandle'] = async (name, blob) => {
    if (typeof engine.db.registerFileHandle === 'function') {
      await engine.db.registerFileHandle(name, blob, BROWSER_FILEREADER, true);
    } else {
      await engine.db.registerFileBuffer(name, new Uint8Array(await blob.arrayBuffer()));
    }
  };
  const { dispose: _, ...db } = over(scheduler, (name, bytes) => engine.db.registerFileBuffer(name, bytes), registerHandle, '', () => true);
  await db.exec(EVENT_LEVELS_SQL);
  return db;
}
