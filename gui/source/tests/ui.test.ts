import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { suggestValuesSql } from '../src/explore/sidebar';
import { parse } from '../src/search/parse';
import { formatCount, inputCount, isoTime, levelName, slowSearchNote, timeRange } from '../src/ui/format';
import { recordSqlHistory, SQL_HISTORY_LIMIT, sqlDraft } from '../src/sql/draft.svelte';
import { attackState, detectionsState, entitiesState, logonsState, resetViewStates, setEntityKind } from '../src/state/views.svelte';
import { localCsv, parseTimeRangeInput, type TableColumn } from '../src/ui/localFilters';
import { topLayer } from '../src/ui/layers';
import { nextTheme } from '../src/ui/theme';
import { type Fixture, openFixture, schema } from './fixture';

let db: Fixture;
beforeAll(async () => { db = await openFixture(); });
afterAll(() => db.close());

describe('format', () => {
  it('formats counts, times and levels', () => {
    expect(formatCount(1868682)).toBe('1,868,682');
    expect(isoTime(Date.UTC(2021, 5, 3, 6, 36, 55, 123))).toBe('2021-06-03 06:36:55.123');
    expect(isoTime(null)).toBe('');
    expect(levelName(3)).toBe('high');
    expect(levelName(null)).toBeNull();
    expect(levelName(-1)).toBe('unknown');
  });

  it('counts inputs, not parts', () => {
    const parts = [{ sources: ['a', 'b'] }, { sources: ['b', 'c'] }];
    expect(inputCount({ parts })).toBe(3);
  });

  it('words the time range in UTC from microseconds', () => {
    const us = (ms: number) => ms * 1000;
    const parts = [
      { time: { min: us(Date.UTC(2021, 5, 3, 6, 0, 0)), max: us(Date.UTC(2021, 5, 3, 7, 0, 0)) } },
      { time: { min: us(Date.UTC(2021, 5, 2, 23, 59, 59)), max: us(Date.UTC(2021, 5, 3, 8, 0, 0)) } },
    ];
    expect(timeRange(parts)).toBe('2021-06-02 23:59:59 to 2021-06-03 08:00:00 UTC');
    expect(timeRange([{ time: { min: null, max: null } }])).toBe('No event has a time');
    expect(timeRange([])).toBe('No event has a time');
  });
});

describe('slow search note', () => {
  it('warns about a search of every field on a large package', () => {
    expect(slowSearchNote(parse('mimikatz'), 1_868_682)).toBe(
      'Searching every field of 1,868,682 events; this can take a minute. A field search such as CommandLine:*mimikatz* is much faster.',
    );
  });

  it('names the index when it is in use', () => {
    expect(slowSearchNote(parse('mimikatz'), 1_868_682, true)).toBe(
      'Searching every field of 1,868,682 events with the full-text index; this can take a few seconds.',
    );
  });

  it('stays quiet for field searches and for packages of 200,000 events or fewer', () => {
    expect(slowSearchNote(parse('CommandLine:*mimikatz*'), 1_868_682)).toBeNull();
    expect(slowSearchNote(parse('mimikatz'), 200_000)).toBeNull();
    expect(slowSearchNote(null, 1_868_682)).toBeNull();
  });
});

describe('theme', () => {
  it('cycles system, light, dark', () => {
    expect([nextTheme('system'), nextTheme('light'), nextTheme('dark')]).toEqual(['light', 'dark', 'system']);
  });
});

describe('value suggestions', () => {
  it('suggests values starting with the prefix, literally', async () => {
    const computer = schema.find('Computer');
    const image = schema.find('Image');
    expect(computer && image).toBeTruthy();
    expect(await db.rows(suggestValuesSql(computer!, 'd'))).toEqual([{ v: 'DC01' }]);
    expect(await db.rows(suggestValuesSql(image!, 'C:\\Tools\\50_'))).toEqual([{ v: 'C:\\Tools\\50_off.exe' }]);
    expect(await db.rows(suggestValuesSql(image!, 'C:\\Tools\\5%'))).toEqual([]);
  });
});

describe('Escape layers', () => {
  const none = { dialog: false, help: false, menu: false, drawer: false, fields: false, column: false };

  it('names the topmost open layer: dialog, help, the Fields sheet, drawer, then the Export menu', () => {
    expect(topLayer({ dialog: true, help: true, menu: true, drawer: true, fields: true, column: true })).toBe('dialog');
    expect(topLayer({ ...none, help: true, drawer: true, fields: true })).toBe('help');
    expect(topLayer({ ...none, menu: true, drawer: true, fields: true })).toBe('fields');
    expect(topLayer({ ...none, menu: true, drawer: true })).toBe('drawer');
    expect(topLayer({ ...none, menu: true })).toBe('menu');
    expect(topLayer({ ...none, fields: true })).toBe('fields');
  });

  it('puts a column menu over the drawer and the Export menu, under the Fields sheet', () => {
    expect(topLayer({ ...none, column: true, drawer: true, menu: true })).toBe('column');
    expect(topLayer({ ...none, column: true, fields: true })).toBe('fields');
    expect(topLayer({ ...none, column: true, help: true })).toBe('help');
  });

  it('leaves Escape to the strip only when no layer is open', () => {
    expect(topLayer(none)).toBeNull();
  });
});

describe('view state persistence', () => {
  it('persists and resets UI state for Entities, Logons, Detections and ATT&CK', () => {
    resetViewStates();
    entitiesState.kind = 'users';
    entitiesState.filters = 'events>=10';
    logonsState.remoteOnly = true;
    logonsState.collapsed = { sessions: true };
    detectionsState.localSearch = 'powershell';
    detectionsState.sortBy = 'events';
    attackState.mode = 'full';
    attackState.search = 'T1059';

    expect(entitiesState.kind).toBe('users');
    expect(logonsState.remoteOnly).toBe(true);
    expect(detectionsState.localSearch).toBe('powershell');
    expect(attackState.mode).toBe('full');

    resetViewStates();
    expect(entitiesState).toEqual({ kind: 'hosts', filters: '', sort: null, byKind: {} });
    expect(logonsState.remoteOnly).toBe(false);
    expect(logonsState.collapsed).toEqual({});
    expect(detectionsState).toEqual({ showEmpty: false, expanded: [], localSearch: '', levelFilter: '', sortBy: 'level', correlationsOnly: false });
    expect(attackState).toEqual({ mode: 'detected', open: [], search: '' });
  });

  it('isolates column filters and sorts per entity kind when switching kinds', () => {
    resetViewStates();
    entitiesState.filters = 'v:DC01';
    entitiesState.sort = { column: 'events', desc: false };
    setEntityKind('ips');
    expect(entitiesState.kind).toBe('ips');
    expect(entitiesState.filters).toBe('');
    expect(entitiesState.sort).toBeNull();
    entitiesState.filters = 'v:10.0.0.1';
    setEntityKind('hosts');
    expect(entitiesState.filters).toBe('v:DC01');
    expect(entitiesState.sort).toEqual({ column: 'events', desc: false });
    setEntityKind('ips');
    expect(entitiesState.filters).toBe('v:10.0.0.1');
    expect(entitiesState.sort).toBeNull();
  });

  it('deduplicates and caps sqlDraft session history at 15 entries', () => {
    sqlDraft.history = [];
    for (let i = 1; i <= 18; i++) recordSqlHistory(`SELECT ${i}`);
    expect(SQL_HISTORY_LIMIT).toBe(15);
    expect(sqlDraft.history).toHaveLength(15);
    expect(sqlDraft.history[0]).toBe('SELECT 18');
    expect(sqlDraft.history[14]).toBe('SELECT 4');
    recordSqlHistory('  SELECT 10  ');
    expect(sqlDraft.history).toHaveLength(15);
    expect(sqlDraft.history[0]).toBe('SELECT 10');
    expect(sqlDraft.history.filter((q) => q === 'SELECT 10')).toHaveLength(1);
    recordSqlHistory('   ');
    expect(sqlDraft.history).toHaveLength(15);
  });
});

describe('time range input and local CSV export', () => {
  it('parses start..end and >=start <end UTC ranges', () => {
    const start = Date.UTC(2026, 2, 14, 14, 0);
    const end = Date.UTC(2026, 2, 14, 14, 30);
    expect(parseTimeRangeInput('2026-03-14 14:00..2026-03-14 14:30')).toEqual([start, end]);
    expect(parseTimeRangeInput('>=2026-03-14 14:00 <2026-03-14 14:30')).toEqual([start, end]);
    expect(parseTimeRangeInput('>=2026-03-14 14:00 <=2026-03-14 14:30')).toEqual([start, end + 1]);
    expect(parseTimeRangeInput('   ')).toBeNull();
    expect(parseTimeRangeInput('2026-03-14 14:30..2026-03-14 14:00')).toEqual({ problem: expect.stringMatching(/after the start/) });
    expect(parseTimeRangeInput('>=2026-03-14')).toEqual({ problem: expect.stringMatching(/start and end/) });
  });

  it('escapes formula prefixes, quotes and preserves plain numbers in localCsv', () => {
    type Row = { name: string; count: number; seen: number };
    const cols: TableColumn<Row>[] = [
      { column: { name: 'name', type: 'text' }, label: 'Name' },
      { column: { name: 'count', type: 'number' }, label: 'Count' },
      { column: { name: 'seen', type: 'time' }, label: 'First seen' },
    ];
    const csv = localCsv(cols, [
      { name: '=cmd|"/c calc"', count: -5, seen: Date.UTC(2026, 2, 14, 14, 0) },
      { name: 'a, "b"', count: 42, seen: Date.UTC(2026, 2, 14, 15, 0) },
    ]);
    expect(csv.startsWith('\uFEFF')).toBe(true);
    expect(csv).toContain('"\'=cmd|""/c calc""",-5,2026-03-14 14:00:00\r\n');
    expect(csv).toContain('"a, ""b""",42,2026-03-14 15:00:00\r\n');
  });
});
