import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Field } from '../src/engine/schema';
import { parse } from '../src/search/parse';
import { SNAPSHOT_SQL } from '../src/explore/export';
import { CELL_MAX_CHARS, centerScroll, columnTracks, COUNT_ONLY_SQL, COUNT_SQL, dropGap, ensureVisible, positionSql, geometry, HEIGHT_CAP, idsSql, indexCovers, nextPage, PAGE, pageSql, type PageRow, resolveSort, ROW, SORT_PREFIX, tableMinWidth, wheelDelta, wheelPosition, wheelScroll, widthOf } from '../src/explore/table';
import { type Fixture, openFixture, schema } from './fixture';

let db: Fixture;
beforeAll(async () => { db = await openFixture(); });
afterAll(() => db.close());

const field = (name: string): Field => {
  const found = schema.find(name);
  if (!found) throw new Error(`fixture has no ${name}`);
  return found;
};
const A = 1, B = 2, CMD = 3, PS = 4294967297, OFF = 4294967298, PROC = 4294967299;
const order = async () => (await db.rows('SELECT _zl_uid FROM view_ids ORDER BY _zl_pos')).map((r) => r._zl_uid);

describe('result list', () => {
  it('uses the chronological index only when all search terms are covered', () => {
    for (const q of [
      '', 'host:DC01', 'EventID:4624 OR Channel:Security', '-Computer:DC02',
      'rule:*powershell*', 'rulekey:r-logon', 'level:>=high', 'tactic:execution',
      'technique:T1059', 'weekday:mon', 'hour:>=22', 'uids:1,2',
    ]) {
      expect(indexCovers(parse(q)), q).toBe(true);
    }
    for (const q of ['powershell', 'host:WS01 AND Image:cmd', 'user:bob', '"level":error', 'level:>=high powershell']) {
      expect(indexCovers(parse(q), false), q).toBe(false);
    }
    for (const q of ['powershell', 'level:>=high powershell', 'host:DC01 AND (powershell OR rule:r-logon)', '-whoami']) {
      expect(indexCovers(parse(q), true), q).toBe(true);
    }
    for (const q of ['"level":error', 'powershell AND Image:cmd', 'user:bob']) {
      expect(indexCovers(parse(q), true), q).toBe(false);
    }
  });

  it('keeps dense positions for filters, tied timestamps and timeless rows in either direction', async () => {
    await db.rows('CREATE OR REPLACE TEMP TABLE explore AS SELECT *, ' +
      'row_number() OVER (ORDER BY _zl_time NULLS LAST, _zl_uid) - 1 AS _zl_pos FROM events');
    for (const desc of [false, true]) {
      for (const where of ['TRUE', '"Computer" = \'DC01\'', '"Computer" IS NULL OR "EventID" = 1', 'FALSE']) {
        await db.rows(idsSql(where, desc));
        const expected = await db.rows('SELECT * FROM view_ids ORDER BY _zl_pos');
        const sql = idsSql(where, desc, null, { events: 6, dated: 5 });
        expect(sql).toContain('FROM explore');
        await db.rows(sql);
        expect(await db.rows('SELECT * FROM view_ids ORDER BY _zl_pos')).toEqual(expected);
      }
    }
  });

  it('timeless events sort last', async () => {
    await db.rows(idsSql('TRUE', false));
    expect(await order()).toEqual([1, 2, 3, 4294967297, 4294967299, 4294967298]);
    await db.rows(idsSql('TRUE', true));
    expect(await order()).toEqual([4294967299, 4294967297, 3, 2, 1, 4294967298]);
  });

  it.each([0, 2, 6])('preserves reverse order with %i dated rows and tied times', async (dated) => {
    const orders = await openFixture([
      'CREATE TEMP TABLE events AS SELECT _zl_uid, CASE WHEN row_number() OVER (ORDER BY _zl_uid) ' +
        `<= ${dated} THEN TIMESTAMP '2026-01-01' END AS _zl_time FROM events`,
      'CREATE TEMP TABLE explore AS SELECT *, row_number() OVER (ORDER BY _zl_time NULLS LAST, _zl_uid) - 1 AS _zl_pos FROM events',
    ]);
    try {
      for (const where of ['TRUE', '_zl_uid > 1']) {
        await orders.rows(idsSql(where, true));
        const expected = await orders.rows('SELECT * FROM view_ids ORDER BY _zl_pos');
        await orders.rows(idsSql(where, true, null, { events: 6, dated }));
        expect(await orders.rows('SELECT * FROM view_ids ORDER BY _zl_pos')).toEqual(expected);
      }
    } finally {
      orders.close();
    }
  });

  it('keeps the time order\'s query text, so cached answers stay valid', () => {
    expect(idsSql('TRUE', true, null)).toBe(
      'CREATE OR REPLACE TEMP TABLE view_ids AS SELECT (row_number() OVER (ORDER BY _zl_time DESC NULLS LAST, _zl_uid DESC) - 1)::BIGINT AS _zl_pos, _zl_uid FROM events WHERE TRUE',
    );
  });

  it.each<[string, boolean, number[]]>([
    ['Image', false, [OFF, CMD, PS, A, B, PROC]],
    ['Image', true, [PS, CMD, OFF, A, B, PROC]],
    ['Computer', false, [A, B, PROC, CMD, PS, OFF]],
    ['EventID', false, [CMD, PS, OFF, A, B, PROC]],
    ['EventID', true, [PROC, B, A, OFF, CMD, PS]],
  ])('sorts by %s (descending: %s), missing values last and ties in time order', async (name, desc, expected) => {
    await db.rows(idsSql('TRUE', desc, field(name)));
    expect(await order()).toEqual(expected);
  });

  it('resolves a sort from the link, falling back to time for a column the package lacks', () => {
    expect(resolveSort(null, schema)).toBeNull();
    expect(resolveSort('_zl_level', schema)).toBe('level');
    expect(resolveSort('image', schema)).toBe(field('Image'));
    expect(resolveSort('Nope', schema)).toBeNull();
  });

  it('sorts by level', async () => {
    await db.rows(idsSql('TRUE', false, 'level'));
    expect(await order()).toEqual([A, CMD, PS, B, PROC, OFF]);
    await db.rows(idsSql('TRUE', true, 'level'));
    expect(await order()).toEqual([PS, CMD, A, B, PROC, OFF]);
  });

  it('sorts text by its first characters, ignoring case, inside the filter', async () => {
    expect(idsSql('TRUE', false, field('Image'))).toContain(`lower(left("Image", ${SORT_PREFIX}))`);
    await db.rows(idsSql(`_zl_uid IN (SELECT _zl_uid FROM events WHERE "Computer" ILIKE 'ws02')`, false, field('Image')));
    expect(await order()).toEqual([OFF, CMD, PS]);
  });

  it('finds an event\'s place in the list', async () => {
    await db.rows(idsSql('TRUE', false));
    expect(await db.rows(positionSql(PS))).toEqual([{ _zl_pos: 3 }]);
    await db.rows(idsSql(`"Computer" = 'DC01'`, false));
    expect(await db.rows(positionSql(PS))).toEqual([]);
    expect(() => positionSql(-1)).toThrow();
  });

  it('exports in the order shown', async () => {
    await db.rows(idsSql('TRUE', true, field('EventID')));
    await db.rows(SNAPSHOT_SQL);
    expect((await db.rows('SELECT _zl_uid FROM export_ids ORDER BY _zl_pos')).map((r) => r._zl_uid)).toEqual([PROC, B, A, OFF, CMD, PS]);
  });

  it('counts results and those with detections', async () => {
    await db.rows(idsSql(`"Computer" = 'DC01'`, false));
    expect(await db.rows(COUNT_SQL)).toEqual([{ n: 3, d: 1 }]);
    expect(await db.rows(COUNT_ONLY_SQL)).toEqual([{ n: 3 }]);
  });

  it('truncates long VARCHAR values on view_ids when maxChars is given, never on export_ids', async () => {
    const long = 'a'.repeat(CELL_MAX_CHARS + 250);
    const fx = await openFixture([`UPDATE events SET "CommandLine" = '${long}' WHERE _zl_uid = 3`]);
    try {
      await fx.rows(idsSql('_zl_uid = 3', false));
      await fx.rows(SNAPSHOT_SQL);
      const [gridRow] = (await fx.rows(pageSql([field('CommandLine')], 0, 1, 'view_ids', false, CELL_MAX_CHARS))) as unknown as PageRow[];
      const [exportRow] = (await fx.rows(pageSql([field('CommandLine')], 0, 1, 'export_ids', false, CELL_MAX_CHARS))) as unknown as PageRow[];
      expect(gridRow._zl_v0?.length).toBe(CELL_MAX_CHARS);
      expect(exportRow._zl_v0?.length).toBe(CELL_MAX_CHARS + 250);
      expect(pageSql([field('CommandLine')], 0, 1, 'export_ids', false, CELL_MAX_CHARS)).not.toContain('left(');
    } finally {
      fx.close();
    }
  });

  it('reads a page as text, with time and level', async () => {
    await db.rows(idsSql('TRUE', false));
    expect(await db.rows(pageSql([field('Computer'), field('EventID'), field(`it's "odd"`)], 2, 4))).toEqual([
      { _zl_pos: 2, _zl_uid: 3, _zl_t: Date.UTC(2021, 5, 3, 6, 5), _zl_lvl: 2, _zl_v0: 'WS02', _zl_v1: '1', _zl_v2: null },
      { _zl_pos: 3, _zl_uid: 4294967297, _zl_t: Date.UTC(2021, 5, 3, 7), _zl_lvl: 4, _zl_v0: 'WS02', _zl_v1: '1', _zl_v2: 'x' },
    ]);
  });

  it('adds the spelling columns on request', async () => {
    await db.rows(idsSql('TRUE', false));
    expect(await db.rows(pageSql([field('Computer')], 5, 6, 'view_ids', true))).toEqual([
      { _zl_pos: 5, _zl_uid: 4294967298, _zl_t: null, _zl_lvl: null, _zl_part: 1, _zl_spelling: '["computer"]', _zl_v0: 'ws02' },
    ]);
  });
});

describe('geometry', () => {
  it('maps scrolling to rows one to one below the cap', () => {
    expect(geometry(100, 280, 0)).toEqual({ height: 2800, first: 0, top: 0, count: 11 });
    expect(geometry(100, 280, 56)).toEqual({ height: 2800, first: 2, top: 56, count: 11 });
    expect(geometry(5, 280, 0)).toEqual({ height: 140, first: 0, top: 0, count: 5 });
    expect(geometry(0, 280, 0)).toEqual({ height: 0, first: 0, top: 0, count: 0 });
  });

  it('geometry scales beyond the height cap', () => {
    const total = 2_000_000;
    const viewport = 560;
    const end = geometry(total, viewport, HEIGHT_CAP - viewport);
    expect(end.height).toBe(HEIGHT_CAP);
    expect(end.first + viewport / ROW).toBe(total);
    expect(end.first + end.count).toBe(total);
    const start = geometry(total, viewport, 0);
    expect([start.first, start.top]).toEqual([0, 0]);
  });

  it('scrolls just enough to show a row', () => {
    expect(ensureVisible(15, 0, 100, 280)).toBe(168);
    expect(ensureVisible(3, 168, 100, 280)).toBe(84);
    expect(ensureVisible(8, 168, 100, 280)).toBe(168);
    for (const position of [0, 1_000_000, 1_999_999]) {
      const slice = geometry(2_000_000, 560, ensureVisible(position, 0, 2_000_000, 560));
      expect(position).toBeGreaterThanOrEqual(slice.first);
      expect(position).toBeLessThan(slice.first + slice.count);
    }
  });
});

describe('nextPage', () => {
  it('asks for the first page the visible rows need that has not loaded', () => {
    expect(nextPage({ first: 0, count: 33 }, new Set())).toBe(0);
    expect(nextPage({ first: PAGE - 10, count: 33 }, new Set([0]))).toBe(1);
    expect(nextPage({ first: PAGE - 10, count: 33 }, new Set([1]))).toBe(0);
    expect(nextPage({ first: PAGE - 10, count: 33 }, new Set([0, 1]))).toBeNull();
  });

  it('skips the pages scrolled past', () => {
    expect(nextPage({ first: 1_000_000, count: 33 }, new Set([0, 1, 2]))).toBe(1_000_000 / PAGE);
  });

  it('takes a predicate and a page size', () => {
    expect(nextPage({ first: 25, count: 10 }, (page) => page === 2, 10)).toBe(3);
    expect(nextPage({ first: 25, count: 10 }, () => true, 10)).toBeNull();
  });

  it('asks for nothing when no row is visible', () => {
    expect(nextPage({ first: 0, count: 0 }, new Set())).toBeNull();
  });
});

describe('wheel past the height cap', () => {
  it('moves by pixels below the cap, as the browser would', () => {
    expect(wheelScroll(100, 84, 100, 280)).toBe(184);
  });

  it('moves by the rows a notch would move below the cap, however long the list', () => {
    const total = 1_868_682;
    const top = wheelScroll(0, 3 * ROW, total, 560);
    // Three rows down: the proportional position maps back to row 3.
    expect((top / (HEIGHT_CAP - 560)) * (total - 560 / ROW)).toBeCloseTo(3, 6);
    expect(wheelScroll(0, -ROW, total, 560)).toBe(0);
    expect(wheelScroll(HEIGHT_CAP - 560, ROW, total, 560)).toBe(HEIGHT_CAP - 560);
  });
});

describe('wheel details', () => {
  it('moves up below the cap', () => {
    expect(wheelScroll(100, -40, 100, 280)).toBe(60);
  });

  it('clamps at the end of a real list', () => {
    const total = 1_868_682;
    expect(wheelScroll(HEIGHT_CAP - 560 - 1, 10 * ROW, total, 560)).toBe(HEIGHT_CAP - 560);
    expect(wheelScroll(3, -10 * ROW, total, 560)).toBe(0);
  });

  it('reads lines as rows and pages as the viewport', () => {
    expect(wheelDelta({ deltaY: 5, deltaMode: 0 }, 560)).toBe(5);
    expect(wheelDelta({ deltaY: 3, deltaMode: 1 }, 560)).toBe(3 * ROW);
    expect(wheelDelta({ deltaY: 1, deltaMode: 2 }, 560)).toBe(560);
  });

  it('does not round away twenty one-pixel deltas past the cap', () => {
    const total = 1_868_682;
    const viewport = 560;
    let kept: number | null = null;
    let scrollTop = 0;
    for (let i = 0; i < 20; i++) {
      kept = wheelPosition(kept, scrollTop, 1, total, viewport);
      scrollTop = Math.round(kept);
    }
    const rows = (kept as number / (HEIGHT_CAP - viewport)) * (total - viewport / ROW);
    expect(rows).toBeCloseTo(20 / ROW, 6);
  });

  it('starts again from the real position after another kind of scroll', () => {
    const next = wheelPosition(1000.4, 5000, 0, 1_868_682, 560);
    expect(next).toBe(5000);
  });
});

describe('column layout', () => {
  const columns = [field('Image'), field('Computer'), field('EventID')];

  it('gives a sized column its width and the others a share of the room', () => {
    expect(columnTracks(columns, { image: 320 })).toBe('224px 112px 320px minmax(160px, 1fr) minmax(160px, 1fr)');
    expect(tableMinWidth(columns, { image: 320 })).toBe(224 + 112 + 320 + 160 + 160);
  });

  it('shows a width being dragged before it is kept', () => {
    expect(columnTracks(columns, { Image: 320 }, { key: 'computer', width: 90 })).toBe('224px 112px 320px 90px minmax(160px, 1fr)');
  });

  it('finds a width whatever the case of the name in the link', () => {
    expect(widthOf({ IMAGE: 300 }, field('Image'))).toBe(300);
    expect(widthOf({}, field('Image'))).toBeNull();
  });

  it('drops a dragged column into the gap nearest the pointer', () => {
    const centers = [100, 300, 500];
    expect(dropGap(centers, 0)).toBe(0);
    expect(dropGap(centers, 150)).toBe(1);
    expect(dropGap(centers, 450)).toBe(2);
    expect(dropGap(centers, 900)).toBe(3);
  });
});

describe('centring a row', () => {
  it('puts the row in the middle of the viewport, within the list', () => {
    expect(centerScroll(100, 1000, 280)).toBe(100 * ROW + ROW / 2 - 140);
    expect(centerScroll(0, 1000, 280)).toBe(0);
    expect(centerScroll(999, 1000, 280)).toBe(1000 * ROW - 280);
    expect(centerScroll(3, 2, 280)).toBe(0);
  });

  it('maps a row past the height cap onto the capped scroll range', () => {
    const total = 2_000_000;
    const top = centerScroll(total / 2, total, 280);
    const slice = geometry(total, 280, top);
    expect(Math.abs(slice.first + 5 - total / 2)).toBeLessThanOrEqual(1);
  });
});
