import { Table, tableFromArrays, Utf8, vectorFromArray } from 'apache-arrow';
import { describe, expect, it } from 'vitest';
import { type Activity, CACHE_MAX_BYTES, isSuperseded, plain, QueryScheduler, type Sender } from '../src/engine/queries';
import { fakeConnection } from './connection';

describe('QueryScheduler', () => {
  it('runs one query at a time, in order', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const a = s.rows('A');
    const b = s.rows('B');
    await c.finish([{ n: 1 }]);
    expect(c.sent).toEqual(['A', 'B']);
    await c.finish([{ n: 2 }]);
    expect(await a).toEqual([{ n: 1 }]);
    expect(await b).toEqual([{ n: 2 }]);
  });

  it('answers repeated text from its cache unless told not to', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const first = s.rows('A');
    await c.finish([{ n: 1 }]);
    await first;
    expect(await s.rows('A')).toEqual([{ n: 1 }]);
    expect(c.sent).toEqual(['A']);
    const fresh = s.rows('A', { cache: false });
    await c.finish([{ n: 2 }]);
    expect(await fresh).toEqual([{ n: 2 }]);
    expect(c.sent).toEqual(['A', 'A']);
  });

  it('a newer request in the lane drops a queued one', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const blocker = s.rows('X');
    const old = s.rows('A', { lane: 'table' });
    const latest = s.rows('B', { lane: 'table' });
    await expect(old).rejects.toSatisfy(isSuperseded);
    await c.finish();
    await blocker;
    await c.finish([{ n: 2 }]);
    expect(await latest).toEqual([{ n: 2 }]);
    expect(c.sent).toEqual(['X', 'B']);
  });

  it('a newer request in the lane cancels the running query', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const old = s.rows('slow', { lane: 'table' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    const latest = s.rows('fast', { lane: 'table' });
    await expect(old).rejects.toSatisfy(isSuperseded);
    expect(c.cancels()).toBe(1);
    await c.finish([{ n: 3 }]);
    expect(await latest).toEqual([{ n: 3 }]);
  });

  it('cancel() stops everything, queued and running', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const a = s.rows('A');
    await new Promise((resolve) => setTimeout(resolve, 0));
    const b = s.rows('B', { lane: 'x' });
    s.cancel();
    await expect(a).rejects.toSatisfy(isSuperseded);
    await expect(b).rejects.toSatisfy(isSuperseded);
  });

  it('a failed query rejects with its own error, and the next one runs', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const bad = s.rows('bad');
    const good = s.rows('good');
    // Watched before the failure, or the rejection is reported as unhandled while the test waits.
    const failed = expect(bad).rejects.toThrow('no such column');
    await c.fail(new Error('Binder Error: no such column'));
    await failed;
    await c.finish([{ ok: true }]);
    expect(await good).toEqual([{ ok: true }]);
  });

  it("cancel('a') leaves another lane's running query alone", async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const b = s.rows('B', { lane: 'b' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    s.cancel('a');
    expect(c.cancels()).toBe(0);
    await c.finish([{ n: 1 }]);
    expect(await b).toEqual([{ n: 1 }]);
  });

  it('cancel() cancels the engine once, and the next queued query still runs', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const a = s.rows('A', { lane: 'x' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    s.cancel();
    await expect(a).rejects.toSatisfy(isSuperseded);
    expect(c.cancels()).toBe(1);
    const next = s.rows('N');
    await c.finish([{ n: 5 }]);
    expect(await next).toEqual([{ n: 5 }]);
    expect(c.sent).toEqual(['A', 'N']);
  });

  it('never sends a query cancelled before it reached the engine', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const first = s.rows('A', { lane: 'table' });
    const second = s.rows('B', { lane: 'table' });
    await expect(first).rejects.toSatisfy(isSuperseded);
    await c.finish([{ n: 2 }]);
    expect(await second).toEqual([{ n: 2 }]);
    expect(c.sent).toEqual(['B']);
  });

  it('cancelPrefix stops the queued and running queries of the lanes under it, and only those', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const running = s.rows('A', { lane: 'explore:results' });
    const watchedRunning = expect(running).rejects.toSatisfy(isSuperseded);
    await new Promise((resolve) => setTimeout(resolve, 0));
    const queued = s.rows('B', { lane: 'explore:strip' });
    const other = s.rows('C', { lane: 'overview:tiles' });
    const lookalike = s.rows('D', { lane: 'explorer:x' });
    s.cancelPrefix('explore:');
    await watchedRunning;
    await expect(queued).rejects.toSatisfy(isSuperseded);
    expect(c.cancels()).toBe(1);
    await c.finish([{ n: 1 }]);
    expect(await other).toEqual([{ n: 1 }]);
    await c.finish([{ n: 2 }]);
    expect(await lookalike).toEqual([{ n: 2 }]);
    expect(c.sent).toEqual(['A', 'C', 'D']);
  });

  it('a cancelled query that the engine still finishes is never answered with rows', async () => {
    const c = fakeConnection();
    const lost: Sender = { send: c.sender.send, cancelSent: async () => false };
    const s = new QueryScheduler(lost);
    const old = s.rows('slow', { lane: 'table' });
    const watched = expect(old).rejects.toSatisfy(isSuperseded);
    await new Promise((resolve) => setTimeout(resolve, 0));
    s.cancel('table');
    await c.finish([{ n: 9 }]);
    await watched;
  });

  it('does not cache a failed query', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const bad = s.rows('Q');
    const failed = expect(bad).rejects.toThrow('boom');
    await c.fail(new Error('boom'));
    await failed;
    const again = s.rows('Q');
    await c.finish([{ n: 1 }]);
    expect(await again).toEqual([{ n: 1 }]);
    expect(c.sent).toEqual(['Q', 'Q']);
  });

  it('exec drains the statement and resolves without rows', async () => {
    const c = fakeConnection();
    const s = new QueryScheduler(c.sender);
    const done = s.exec('CREATE TEMP TABLE t AS SELECT 1');
    await c.finish();
    await expect(done).resolves.toBeUndefined();
  });
});

describe("the scheduler's activity", () => {
  const IDLE: Activity = { queries: 0, scan: null, waiting: false };

  it('counts the queries queued or running, down to none once they answer', async () => {
    const c = fakeConnection();
    const seen: Activity[] = [];
    const s = new QueryScheduler(c.sender, { onActivity: (activity) => seen.push(activity) });
    const a = s.rows('A');
    const b = s.exec('B');
    expect(seen.at(-1)).toEqual({ ...IDLE, queries: 2 });
    await c.finish();
    expect(seen.at(-1)).toEqual({ ...IDLE, queries: 1 });
    await c.finish();
    await Promise.all([a, b]);
    expect(seen.at(-1)).toEqual(IDLE);
  });

  it('is not woken by an answer from the cache', async () => {
    const c = fakeConnection();
    const seen: Activity[] = [];
    const s = new QueryScheduler(c.sender, { onActivity: (activity) => seen.push(activity) });
    const first = s.rows('A');
    await c.finish([{ n: 1 }]);
    await first;
    seen.length = 0;
    expect(await s.rows('A')).toEqual([{ n: 1 }]);
    expect(seen).toEqual([]);
  });

  it('drops a stopped query from the count at once, and the running one when the engine gives it up', async () => {
    const c = fakeConnection();
    const seen: Activity[] = [];
    const s = new QueryScheduler(c.sender, { onActivity: (activity) => seen.push(activity) });
    const running = s.rows('A');
    const queued = s.rows('B');
    const stopped = Promise.all([expect(running).rejects.toSatisfy(isSuperseded), expect(queued).rejects.toSatisfy(isSuperseded)]);
    await new Promise((resolve) => setTimeout(resolve, 0));
    s.cancel();
    await stopped;
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(seen.at(-1)).toEqual(IDLE);
  });
});

describe('plain', () => {
  it('turns exact 64-bit integers into numbers and refuses the rest', () => {
    expect(plain(7n, 'n')).toBe(7);
    expect(() => plain(9007199254740993n, 'big')).toThrowError(/big/);
  });

  it('turns Arrow lists into arrays', () => {
    expect(plain({ toArray: () => BigInt64Array.from([1n, 2n]) }, 'l')).toEqual([1, 2]);
    expect(plain({ toArray: () => ['a', 'b'] }, 'l')).toEqual(['a', 'b']);
  });

  it('reads what apache-arrow hands back for a BIGINT column', () => {
    const table = tableFromArrays({ n: BigInt64Array.from([42n]) });
    const row = table.get(0)?.toJSON() as Record<string, unknown>;
    expect(plain(row.n, 'n')).toBe(42);
  });

  it('extracts real apache-arrow RecordBatches column-by-column with exact parity to plain()', async () => {
    const base = tableFromArrays({
      i32: Int32Array.from([1, -2, 3]),
      f64: Float64Array.from([1.5, 0, 2.25]),
      flag: [true, false, true],
      big: BigInt64Array.from([10n, 42n, 99n]),
      list: [[1, 2], null, [3]],
    });
    const arrow = new Table({
      text: vectorFromArray(['alpha', null, 'gamma'], new Utf8()),
      i32: base.getChildAt(0)!,
      f64: base.getChildAt(1)!,
      flag: base.getChildAt(2)!,
      big: base.getChildAt(3)!,
      list: base.getChildAt(4)!,
    });
    const sender: Sender = {
      async send() {
        return (async function* () {
          for (const batch of arrow.batches) yield batch;
        })();
      },
      async cancelSent() {
        return true;
      },
    };
    const scheduler = new QueryScheduler(sender);
    const actual = await scheduler.rows('SELECT arrow');
    const expected = arrow.batches.flatMap((batch) =>
      batch.toArray().map((row) => {
        const obj = row.toJSON() as Record<string, unknown>;
        return Object.fromEntries(Object.keys(obj).map((k) => [k, plain(obj[k], k)]));
      }),
    );
    expect(actual).toEqual(expected);
  });

  it('stops iterating Arrow batches immediately after cancel', async () => {
    let yielded = 0;
    let scheduler: QueryScheduler;
    const sender: Sender = {
      async send() {
        return (async function* () {
          yielded += 1;
          scheduler.cancel('stream');
          yield { toArray: () => [{ toJSON: () => ({ n: 1 }) }] };
          yielded += 1;
          yield { toArray: () => [{ toJSON: () => ({ n: 2 }) }] };
        })();
      },
      async cancelSent() {
        return true;
      },
    };
    scheduler = new QueryScheduler(sender);
    await expect(scheduler.rows('SELECT stream', { lane: 'stream' })).rejects.toSatisfy(isSuperseded);
    expect(yielded).toBe(1);
  });

  it('throws Superseded on mid-stream cancel during metadata reads without poisoning text/field caches', async () => {
    const sent: string[] = [];
    let sizeCalls = 0;
    let groupCalls = 0;
    let colSizeCalls = 0;
    let scheduler: QueryScheduler;
    const textPred = `_zl_uid IN (SELECT _zl_uid FROM fulltext WHERE contains(_zl_text, lower('alpha')))`;
    const fieldPred = `_zl_uid IN (SELECT _zl_uid FROM events WHERE contains(lower("CommandLine"), lower('50_off')))`;
    const sender: Sender = {
      async send(sql: string) {
        sent.push(sql);
        if (sql.includes("parquet_metadata('text.parquet')") && sql.includes('total_uncompressed_size')) {
          const call = ++sizeCalls;
          return (async function* () {
            if (call === 1) scheduler.cancel('t1');
            yield { toArray: () => [{ toJSON: () => ({ b: 64 * 1024 * 1024 }) }] };
          })();
        }
        if (sql.includes("parquet_metadata('text.parquet')") && sql.includes('stats_min_value')) {
          const call = ++groupCalls;
          return (async function* () {
            if (call === 1) scheduler.cancel('t2');
            yield { toArray: () => [{ toJSON: () => ({ first: 0 }) }] };
            yield { toArray: () => [{ toJSON: () => ({ first: 100 }) }] };
          })();
        }
        if (sql.includes("parquet_metadata('events.parquet')") && sql.includes('total_uncompressed_size')) {
          const call = ++colSizeCalls;
          return (async function* () {
            if (call === 1) scheduler.cancel('f1');
            yield { toArray: () => [{ toJSON: () => ({ c: 'CommandLine', b: 1e9 }) }] };
          })();
        }
        if (sql.includes("parquet_metadata('events.parquet')") && sql.includes('stats_min_value')) {
          return (async function* () {
            yield { toArray: () => [{ toJSON: () => ({ first: 0 }) }] };
          })();
        }
        return (async function* () {})();
      },
      async cancelSent() {
        return true;
      },
    };
    scheduler = new QueryScheduler(sender);
    await expect(scheduler.rows(`SELECT 1 WHERE ${textPred}`, { lane: 't1' })).rejects.toSatisfy(isSuperseded);
    await expect(scheduler.rows(`SELECT 1 WHERE ${textPred}`, { lane: 't2' })).rejects.toSatisfy(isSuperseded);
    await scheduler.rows(`SELECT 1 WHERE ${textPred}`, { lane: 't3' });
    expect(sizeCalls).toBe(2);
    expect(groupCalls).toBe(2);
    expect(sent.filter((sql) => /^INSERT INTO _zl_tm_1/.test(sql))).toHaveLength(1);

    await expect(scheduler.rows(`SELECT 1 WHERE ${fieldPred}`, { lane: 'f1' })).rejects.toSatisfy(isSuperseded);
    await scheduler.rows(`SELECT 1 WHERE ${fieldPred}`, { lane: 'f2' });
    expect(colSizeCalls).toBe(2);
    expect(sent.some((sql) => sql.startsWith('CREATE OR REPLACE TEMP TABLE _zl_fm_1'))).toBe(true);
  });

  it('evicts oldest LRU entries when cached bytes exceed cacheMaxBytes and skips oversized entries', async () => {
    expect(CACHE_MAX_BYTES).toBe(32 * 1024 * 1024);
    const c = fakeConnection();
    // Each 60-char row estimates to ~250 bytes: two fit in 600 bytes, the third evicts the LRU entry.
    const s = new QueryScheduler(c.sender, { cacheMaxBytes: 600 });
    const a = s.rows('A');
    await c.finish([{ v: 'a'.repeat(60) }]);
    await a;
    const b = s.rows('B');
    await c.finish([{ v: 'b'.repeat(60) }]);
    await b;
    // Touch A so B becomes oldest LRU entry before C forces eviction.
    expect(await s.rows('A')).toEqual([{ v: 'a'.repeat(60) }]);
    const d = s.rows('C');
    await c.finish([{ v: 'c'.repeat(60) }]);
    await d;
    expect(c.sent).toEqual(['A', 'B', 'C']);
    // A stays cached; B was evicted by byte budget.
    await s.rows('A');
    expect(c.sent).toEqual(['A', 'B', 'C']);
    const bAgain = s.rows('B');
    await c.finish([{ v: 'b2' }]);
    await bAgain;
    expect(c.sent).toEqual(['A', 'B', 'C', 'B']);
    // Oversized single entry is not cached.
    const big = s.rows('BIG');
    await c.finish([{ v: 'x'.repeat(500) }]);
    await big;
    const bigAgain = s.rows('BIG');
    await c.finish([{ v: 'x'.repeat(500) }]);
    await bigAgain;
    expect(c.sent.filter((sql) => sql === 'BIG')).toHaveLength(2);
  });
});
