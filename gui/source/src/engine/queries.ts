import { FieldMatches, type Scan, type Stop, TextMatches, type TextSource } from './textMatches';

/** A query the page no longer wants: a newer one replaced it in its lane, or the page was stopped. */
export class Superseded extends Error {
  constructor() {
    super('This query was replaced by a newer one or stopped');
    this.name = 'Superseded';
  }
}

export function isSuperseded(error: unknown): boolean {
  return error instanceof Superseded;
}

interface ArrowColumn {
  type?: { typeId?: number; bitWidth?: number };
  get(index: number): unknown;
}

interface ColumnarBatch {
  schema?: { fields: { name: string }[] };
  numRows?: number;
  getChildAt?(index: number): ArrowColumn | null;
}

type Batch = { toArray(): { toJSON(): Record<string, unknown> }[] } & ColumnarBatch;

/** What the scheduler needs from a DuckDB-WASM connection. */
export interface Sender {
  send(sql: string): Promise<AsyncIterable<Batch>>;
  cancelSent(): Promise<boolean>;
}

export interface QueryOptions {
  /** Identical text is answered from memory; pass false when the text stays the same but the data changed. */
  cache?: boolean;
  /** A newer request in the same lane supersedes this one, whether it is queued or running. */
  lane?: string;
}

/** What the page is waiting for, for the activity bar. */
export interface Activity {
  /** Queries queued or running. */
  queries: number;
  /** How far the running query's scan of a whole file has got, while it runs one. */
  scan: Scan | null;
  /** Whether the running query waits for the full-text index to load. */
  waiting: boolean;
}

interface Job {
  sql: string;
  lane: string | null;
  rows: boolean;
  cache: boolean;
  cancelled: boolean;
  /** Ends a wait the running job is in, such as for the full-text index to arrive. */
  wake: (() => void) | null;
  resolve(rows: Record<string, unknown>[]): void;
  reject(error: unknown): void;
}

const CACHE_ENTRIES = 256;
export const CACHE_MAX_BYTES = 32 * 1024 * 1024;
const CACHE_ENTRY_MAX_BYTES = 16 * 1024 * 1024;

// Arrow Type IDs for primitives whose get() values never need plain() conversion.
// Int (2) includes Int64/Uint64, so only widths <= 32 skip plain().
function isRawArrowType(col: ArrowColumn | null): boolean {
  const id = col?.type?.typeId;
  if (id === 5 || id === 20 || id === 3 || id === 6) return true;
  return id === 2 && col?.type?.bitWidth !== undefined && col.type.bitWidth <= 32;
}

function estimateValueBytes(value: unknown, depth = 0): number {
  if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') return 8;
  if (typeof value === 'string') return value.length * 2 + 16;
  if (typeof value === 'bigint') return 16;
  if (depth >= 4) return 32;
  if (Array.isArray(value)) {
    let total = 32;
    for (let i = 0; i < value.length; i++) total += estimateValueBytes(value[i], depth + 1);
    return total;
  }
  if (typeof value === 'object') {
    let total = 64;
    for (const key of Object.keys(value)) {
      total += key.length * 2 + 16 + estimateValueBytes((value as Record<string, unknown>)[key], depth + 1);
    }
    return total;
  }
  return 8;
}

function estimateRowsBytes(rows: Record<string, unknown>[]): number {
  let total = 32;
  for (let r = 0; r < rows.length; r++) total += estimateValueBytes(rows[r], 0);
  return total;
}

/** A value as the views use it: exact 64-bit integers as numbers, lists as arrays. */
export function plain(value: unknown, column: string): unknown {
  if (typeof value === 'bigint') {
    const number = Number(value);
    if (!Number.isSafeInteger(number)) {
      throw new Error(`column ${column} holds ${value}, which JavaScript cannot hold exactly; select it as text`);
    }
    return number;
  }
  if (value !== null && typeof value === 'object' && typeof (value as { toArray?: unknown }).toArray === 'function') {
    return Array.from((value as { toArray(): ArrayLike<unknown> }).toArray(), (item) => plain(item, column));
  }
  return value;
}

/**
 * Every query of the page, one at a time on the single connection. Queries
 * go through send(), which cancelSent() can stop: a search over every field
 * of millions of events runs for a minute, and nothing else could run until it
 * ended if it could not be stopped.
 */
export class QueryScheduler {
  private readonly conn: Sender;
  private readonly queue: Job[] = [];
  private running: Job | null = null;
  private readonly cache = new Map<string, { rows: Record<string, unknown>[]; bytes: number }>();
  private cacheBytes = 0;
  private readonly cacheMaxBytes: number;
  private readonly matches: TextMatches;
  private readonly fields: FieldMatches;
  private readonly onActivity: (activity: Activity) => void;
  private scan: Scan | null = null;
  private waiting = false;

  /**
   * largeColumn: the column size from which a field match gets a table; sliceBytes: how much each slice of its scan reads. Tests lower both.
   * onActivity: told whenever what the page waits for changes.
   */
  constructor(
    conn: Sender,
    options: { largeColumn?: number; sliceBytes?: number; cacheMaxBytes?: number; onActivity?: (activity: Activity) => void } = {},
  ) {
    this.conn = conn;
    this.cacheMaxBytes = options.cacheMaxBytes ?? CACHE_MAX_BYTES;
    this.onActivity = options.onActivity ?? (() => {});
    const progress = (scan: Scan) => {
      this.scan = scan;
      this.report();
    };
    const runMeta = (sql: string) => this.collect(sql, true, () => this.running?.cancelled ?? false);
    this.matches = new TextMatches(runMeta, progress, options.sliceBytes);
    this.fields = new FieldMatches(runMeta, options.largeColumn, options.sliceBytes, progress);
  }

  rows<T = Record<string, unknown>>(sql: string, options: QueryOptions = {}): Promise<T[]> {
    const lane = options.lane ?? null;
    this.supersede(lane);
    const cache = options.cache ?? true;
    const hit = cache ? this.cache.get(sql) : undefined;
    if (hit) {
      this.cache.delete(sql);
      this.cache.set(sql, hit);
      return Promise.resolve(hit.rows as T[]);
    }
    return this.enqueue(sql, lane, true, cache) as Promise<T[]>;
  }

  exec(sql: string, options: { lane?: string } = {}): Promise<void> {
    const lane = options.lane ?? null;
    this.supersede(lane);
    return this.enqueue(sql, lane, false, false).then(() => undefined);
  }

  /** Stop the queued and running queries of a lane; with no lane, stop them all. */
  cancel(lane?: string): void {
    this.drop(lane === undefined ? () => true : (job) => job.lane === lane);
  }

  /** Stop the queued and running queries of every lane whose name starts with the prefix. */
  cancelPrefix(prefix: string): void {
    this.drop((job) => job.lane !== null && job.lane.startsWith(prefix));
  }

  /** The first bare-word query loads the full-text index. */
  useTextIndex(source: TextSource): void {
    this.matches.use(source);
  }

  private supersede(lane: string | null): void {
    if (lane !== null) this.drop((job) => job.lane === lane);
  }

  private drop(match: (job: Job) => boolean): void {
    const queued = this.queue.length;
    for (let i = this.queue.length - 1; i >= 0; i--) {
      const job = this.queue[i];
      if (match(job)) {
        this.queue.splice(i, 1);
        job.reject(new Superseded());
      }
    }
    if (this.queue.length !== queued) this.report();
    const running = this.running;
    if (running && !running.cancelled && match(running)) {
      running.cancelled = true;
      running.wake?.();
      // The job is already marked and will reject as superseded whatever happens;
      // a failed cancel only means the engine finishes the query first.
      this.conn.cancelSent().catch(() => false);
    }
  }

  private enqueue(sql: string, lane: string | null, rows: boolean, cache: boolean): Promise<Record<string, unknown>[]> {
    return new Promise((resolve, reject) => {
      this.queue.push({ sql, lane, rows, cache, cancelled: false, wake: null, resolve, reject });
      this.report();
      void this.pump();
    });
  }

  private async pump(): Promise<void> {
    if (this.running || this.queue.length === 0) return;
    const job = this.queue.shift() as Job;
    this.running = job;
    try {
      const stop = this.stopOf(job);
      const sql = await this.fields.prepare(await this.matches.prepare(job.sql, stop), stop);
      // The matches are built: what runs now is the query itself, however long it takes.
      if (this.scan) {
        this.scan = null;
        this.report();
      }
      // A cancel that came before the statement was sent had nothing in the engine to stop.
      if (job.cancelled) throw new Superseded();
      const out = await this.collect(sql, job.rows, () => job.cancelled);
      if (job.cancelled) throw new Superseded();
      if (job.cache) this.remember(job.sql, out);
      job.resolve(out);
    } catch (error) {
      job.reject(job.cancelled ? new Superseded() : error);
    } finally {
      this.running = null;
      this.scan = null;
      this.waiting = false;
      this.report();
      void this.pump();
    }
  }

  private report(): void {
    this.onActivity({ queries: this.queue.length + (this.running ? 1 : 0), scan: this.scan, waiting: this.waiting });
  }

  private stopOf(job: Job): Stop {
    return {
      cancelled: () => job.cancelled,
      superseded: () => new Superseded(),
      until: (promise) =>
        new Promise((resolve, reject) => {
          if (job.cancelled) {
            reject(new Superseded());
            return;
          }
          const settle = () => {
            job.wake = null;
            this.waiting = false;
            this.report();
          };
          job.wake = () => {
            settle();
            reject(new Superseded());
          };
          this.waiting = true;
          this.report();
          promise.then(
            (value) => {
              settle();
              resolve(value);
            },
            (error: unknown) => {
              settle();
              reject(error);
            },
          );
        }),
    };
  }

  private async collect(sql: string, keep = true, cancelled: () => boolean = () => false): Promise<Record<string, unknown>[]> {
    const reader = await this.conn.send(sql);
    if (cancelled()) throw new Superseded();
    const out: Record<string, unknown>[] = [];
    for await (const batch of reader) {
      if (cancelled()) throw new Superseded();
      if (!keep) continue;
      if (batch.schema?.fields && typeof batch.getChildAt === 'function' && typeof batch.numRows === 'number') {
        const fields = batch.schema.fields;
        const count = fields.length;
        const names = new Array<string>(count);
        const cols = new Array<ArrowColumn | null>(count);
        const raw = new Array<boolean>(count);
        for (let c = 0; c < count; c++) {
          const col = batch.getChildAt(c);
          names[c] = fields[c].name;
          cols[c] = col;
          raw[c] = isRawArrowType(col);
        }
        const rows = batch.numRows;
        for (let r = 0; r < rows; r++) {
          const clean: Record<string, unknown> = {};
          for (let c = 0; c < count; c++) {
            const col = cols[c];
            const value = col ? col.get(r) : null;
            clean[names[c]] = raw[c] ? value : plain(value, names[c]);
          }
          out.push(clean);
        }
      } else {
        for (const row of batch.toArray()) {
          const object = row.toJSON();
          const clean: Record<string, unknown> = {};
          for (const key of Object.keys(object)) clean[key] = plain(object[key], key);
          out.push(clean);
        }
      }
    }
    if (cancelled()) throw new Superseded();
    return out;
  }

  private remember(sql: string, rows: Record<string, unknown>[]): void {
    const existing = this.cache.get(sql);
    if (existing) {
      this.cacheBytes -= existing.bytes;
      this.cache.delete(sql);
    }
    const bytes = estimateRowsBytes(rows);
    if (bytes > Math.min(CACHE_ENTRY_MAX_BYTES, this.cacheMaxBytes)) return;
    this.cache.set(sql, { rows, bytes });
    this.cacheBytes += bytes;
    while (this.cache.size > CACHE_ENTRIES || this.cacheBytes > this.cacheMaxBytes) {
      const oldest = this.cache.entries().next().value;
      if (oldest === undefined) break;
      this.cache.delete(oldest[0]);
      this.cacheBytes -= oldest[1].bytes;
    }
  }
}
