import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { EVENT_LEVELS_SQL } from '../src/engine/sql';
import { decode, EMPTY, encode, historyMode, TIME_LIMIT } from '../src/state/hash';
import { combineWhere, DETECTIONS_PREDICATE, timePredicate } from '../src/state/where';
import { type Fixture, openFixture } from './fixture';

const EXPLORE = { ...EMPTY, route: 'explore' as const };

let db: Fixture;
beforeAll(async () => { db = await openFixture(); });
afterAll(() => db.close());

describe('hash', () => {
  const full = { route: 'detections' as const, q: 'host:"DC 01" & x', t: [1622700000000, 1622703600000] as [number, number], d: true,
    cols: ['Computer', 'a,b', 'it\'s "odd"', 'x~1'], uid: 4294967297, desc: true, sort: 'Computer',
    widths: { Computer: 320, 'x~1': 90 } };

  it('round-trips every field', () => {
    expect(decode(encode(full))).toEqual(full);
  });

  it('writes nothing for defaults', () => {
    expect(encode(EMPTY)).toBe('#/overview');
    expect(decode('')).toEqual(EMPTY);
  });

  it('keeps an empty column list distinct from the default', () => {
    expect(decode(encode({ ...EXPLORE, cols: [] })).cols).toEqual([]);
  });

  it('writes a width beside its column and escapes ~ in names', () => {
    expect(encode({ ...EXPLORE, cols: ['Image', 'a~b'], widths: { Image: 320, gone: 99 } })).toBe('#/explore?cols=Image~320,a%7Eb');
    expect(encode({ ...EXPLORE, sort: '_zl_level' })).toBe('#/explore?sort=_zl_level');
  });

  it('reads old column lists, clamps widths and ignores an empty sort', () => {
    expect(decode('#/explore?cols=a,b')).toEqual({ ...EXPLORE, cols: ['a', 'b'] });
    expect(decode('#/explore?cols=a~5,b~99999,c~x').widths).toEqual({ a: 60, b: 1200 });
    expect(decode('#/explore?cols=a~5,b~99999,c~x').cols).toEqual(['a', 'b', 'c~x']);
    expect(decode('#/explore?sort=').sort).toBeNull();
    expect(decode('#/explore?sort=%E0%A4%A').sort).toBeNull();
  });

  it('ignores malformed parts and keeps the rest', () => {
    expect(decode('#/explore?q=%E0%A4%A&d=1&t=9~3&uid=-4&uid=x')).toEqual({ ...EXPLORE, d: true });
  });
});

describe('hash hardening', () => {
  it('reads only canonical integers for t and uid', () => {
    expect(decode('#/explore?t=~5')).toEqual(EXPLORE);
    expect(decode('#/explore?t=1e3~2e3')).toEqual(EXPLORE);
    expect(decode('#/explore?uid=0x10')).toEqual(EXPLORE);
    expect(decode('#/explore?uid=')).toEqual(EXPLORE);
    expect(decode('#/explore?uid=0').uid).toBe(0);
  });

  it('drops empty column names but keeps an empty list', () => {
    expect(decode('#/explore?cols=a,,b').cols).toEqual(['a', 'b']);
    expect(decode('#/explore?cols=').cols).toEqual([]);
  });

  it('replaces lone surrogates instead of throwing', () => {
    const hash = encode({ ...EXPLORE, q: 'a\uD800b', cols: ['x\uDC00'] });
    expect(decode(hash)).toEqual({ ...EXPLORE, q: 'a\uFFFDb', cols: ['x\uFFFD'] });
  });
});

describe('where', () => {
  it('limits time to a half-open range', async () => {
    const from = Date.UTC(2021, 5, 3, 6, 0, 0);
    const predicate = timePredicate([from, from + 5 * 60_000]) as string;
    expect(await db.uids(predicate)).toEqual([1, 2]);
    expect(timePredicate(null)).toBeNull();
  });

  it('keeps only events with a detection', async () => {
    expect(await db.uids(DETECTIONS_PREDICATE)).toEqual([1, 3, 4294967297]);
  });

  it('keeps orphan hits at rank -1 in event_levels via LEFT JOIN', async () => {
    const fx = await openFixture([
      'INSERT INTO hits VALUES (999, 2)',
      EVENT_LEVELS_SQL.replace('CREATE OR REPLACE TEMP TABLE', 'CREATE OR REPLACE TABLE'),
    ]);
    try {
      expect(await fx.rows('SELECT _zl_uid, _zl_lvl FROM event_levels WHERE _zl_uid = 2')).toEqual([{ _zl_uid: 2, _zl_lvl: -1 }]);
      expect(await fx.uids(DETECTIONS_PREDICATE)).toEqual([1, 2, 3, 4294967297]);
    } finally {
      fx.close();
    }
  });

  it('joins predicates and treats none as everything', () => {
    expect(combineWhere(undefined)).toBe('TRUE');
    expect(combineWhere([])).toBe('TRUE');
    expect(combineWhere(['a = 1', { toString: () => 'b = 2' }, true])).toBe('(a = 1) AND (b = 2)');
  });
});

describe('routes and history', () => {
  it('decodes a Phase 2 link', () => {
    expect(decode('#/explore?q=EventID%3A4688&d=1')).toEqual({ ...EXPLORE, q: 'EventID:4688', d: true });
  });

  it('opens an unknown view as the overview, keeping its filters', () => {
    expect(decode('#/nowhere?q=x')).toEqual({ ...EMPTY, q: 'x' });
  });

  it('round-trips the Phase 4 views', () => {
    for (const route of ['attack', 'entities', 'processes', 'sql'] as const) {
      expect(decode(encode({ ...EMPTY, route, q: 'x' }))).toEqual({ ...EMPTY, route, q: 'x' });
    }
  });

  it('refuses a time range past what dates can hold, with room for a year of bins', () => {
    expect(decode(`#/explore?t=0~${TIME_LIMIT + 1}`).t).toBeNull();
    expect(decode(`#/explore?t=${-TIME_LIMIT}~0`).t).toEqual([-TIME_LIMIT, 0]);
    expect(TIME_LIMIT + 366 * 86_400_000).toBeLessThan(8_640_000_000_000_000);
  });

  it('history pushes searches and replaces steps', () => {
    const base = { ...EXPLORE, uid: 1 };
    expect(historyMode(base, { ...base, uid: 2 })).toBe('replace');
    expect(historyMode(base, { ...base, cols: ['A'] })).toBe('replace');
    expect(historyMode(base, { ...base, desc: true })).toBe('replace');
    expect(historyMode(base, { ...base, sort: 'Image' })).toBe('replace');
    expect(historyMode(base, { ...base, cols: ['A'], widths: { A: 200 } })).toBe('replace');
    expect(historyMode(base, { ...base, uid: null })).toBe('push');
    expect(historyMode(base, { ...base, q: 'x' })).toBe('push');
    expect(historyMode(base, { ...base, t: [1, 2] })).toBe('push');
    expect(historyMode(base, { ...base, route: 'overview' })).toBe('push');
  });
});
