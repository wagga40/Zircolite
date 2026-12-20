import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Superseded } from '../src/engine/queries';
import { csvLine } from '../src/explore/export';
import { columnWidths, consoleColumns, eventIds, LOGGING_SQL, type Narrowing, numericType, resultSql, runQuery, SqlRefused, TABLES_SQL, trimStatement } from '../src/sql/console';
import { applyLocalCell, localSchema, localWhere, sortClause } from '../src/ui/localFilters';
import { type Fixture, openFixture } from './fixture';

let db: Fixture;
beforeAll(async () => { db = await openFixture(); });
afterAll(() => db.close());

const send = (sql: string) => db.rows(sql);
const events = async () => Number((await db.rows('SELECT count(*) AS n FROM events'))[0].n);

describe('what the console runs', () => {
  it('runs one SELECT, in any of its forms', async () => {
    for (const text of ['SELECT 1', 'WITH a AS (SELECT 1 AS x) SELECT * FROM a', 'VALUES (1)', 'FROM events', 'SELECT 1 -- note', 'DESCRIBE events']) {
      await expect(runQuery(send, text), text).resolves.toHaveProperty('columns');
    }
  });

  it('never changes the package, whatever it is given', async () => {
    const before = await events();
    const texts = [
      'DROP TABLE events', "INSERT INTO hits VALUES (0, 1)", "ATTACH 'x.db'", "COPY events TO 'x.csv'", 'SET threads = 1', 'PRAGMA version',
      'DELETE FROM events', 'SELECT 1; DROP TABLE events', 'SELECT 1) ; DROP TABLE events; SELECT * FROM (SELECT 1',
      'SELECT 1) ; CREATE TABLE zl_probe AS SELECT 42 AS x; SELECT * FROM (SELECT 1', 'CREATE TABLE zl_probe AS SELECT 42 AS x',
    ];
    for (const text of texts) await expect(runQuery(send, text), text).rejects.toBeInstanceOf(Error);
    expect(await events()).toBe(before);
    await expect(db.rows('SELECT * FROM zl_probe')).rejects.toThrow();
  });

  it('keeps the answer, or the error, when switching logging off fails', async () => {
    const failing = (sql: string) => (sql === LOGGING_SQL ? Promise.reject(new Error('stopped')) : send(sql));
    await expect(runQuery(failing, 'SELECT 1 AS a')).resolves.toHaveProperty('rows', [['1']]);
    await expect(runQuery(failing, 'SELECT * FROM evnts')).rejects.toThrow(/^Catalog Error/);
  });

  it('calls only a real refusal a refusal', async () => {
    await expect(runQuery(send, 'DROP TABLE events')).rejects.toBeInstanceOf(SqlRefused);
    await expect(runQuery(send, 'DROP TABLE events')).rejects.toThrow(/^only one SELECT query runs here/);
    await expect(runQuery(send, ' ; ')).rejects.toThrow('the query is empty');
    const typo = await runQuery(send, 'SELECT * FROM evnts').catch((e: unknown) => e as Error);
    expect(typo).toBeInstanceOf(Error);
    expect(typo).not.toBeInstanceOf(SqlRefused);
    expect((typo as Error).message).toMatch(/^Catalog Error/);
    expect((typo as Error).message).not.toMatch(/LINE \d/);
  });

  it('switches logging off through the page even when the run was superseded or its view is gone', async () => {
    const logging = async () => String((await db.rows(LOGGING_SQL))[0].on);
    // The console's scope: it answers until the result arrives, then the view goes and every call is refused.
    let gone = false;
    const scoped = async (sql: string) => {
      if (gone) throw new Superseded();
      const out = await send(sql);
      if (sql.startsWith('SELECT CAST(c0')) {
        gone = true;
        throw new Superseded();
      }
      return out;
    };
    const reset: string[] = [];
    const page = (sql: string) => {
      reset.push(sql);
      return send(sql);
    };
    await expect(runQuery(scoped, "SELECT * FROM enable_logging(storage := 'memory')", page)).rejects.toBeInstanceOf(Superseded);
    expect(reset[0]).toBe(LOGGING_SQL);
    expect(await logging()).toBe('false');
  });

  it('keeps the answer, or the error, when the page refuses the reset', async () => {
    const refusing = () => Promise.reject(new Superseded());
    await expect(runQuery(send, 'SELECT 1 AS a', refusing)).resolves.toHaveProperty('rows', [['1']]);
    await expect(runQuery(send, 'SELECT * FROM evnts', refusing)).rejects.toThrow(/^Catalog Error/);
  });

  it('switches off the logging a query turned on', async () => {
    const logging = async () => String((await db.rows(LOGGING_SQL))[0].on);
    await runQuery(send, "SELECT * FROM enable_logging(storage := 'memory')");
    expect(await logging()).toBe('false');
    await db.rows("SELECT * FROM enable_logging(storage := 'memory')");
    expect(await logging()).toBe('true');
    await runQuery(send, 'SELECT * FROM nothing_here').catch(() => {});
    expect(await logging()).toBe('false');
  });
});

describe('what the console shows', () => {
  it('keeps 64-bit values exact and NULL apart from text', async () => {
    const result = await runQuery(send, 'SELECT 9007199254740993::BIGINT AS big, NULL AS nothing, \'\' AS empty');
    expect(result.columns.map((c) => c.name)).toEqual(['big', 'nothing', 'empty']);
    expect(result.rows).toEqual([['9007199254740993', null, '']]);
    expect(result.more).toBe(false);
  });

  it('keeps two columns of one name, and a trailing comment', async () => {
    const result = await runQuery(send, 'SELECT 1 AS a, 2 AS a -- the same name twice');
    expect(result.rows).toEqual([['1', '2']]);
    expect(result.columns).toHaveLength(2);
  });

  it('says when there are more rows than it shows', async () => {
    const result = await runQuery(send, 'SELECT * FROM range(10001)');
    expect(result.rows).toHaveLength(10_000);
    expect(result.more).toBe(true);
  });

  it('doubles quotes so the text stays one literal', () => {
    expect(resultSql("SELECT 'a' -- x", 1, 5)).toBe("SELECT CAST(c0 AS VARCHAR) AS c0 FROM query('SELECT ''a'' -- x') AS _zl_q(c0) LIMIT 5");
  });

  it('drops the semicolons a console habitually gets', () => {
    expect(trimStatement('  SELECT 1;  ;\n')).toBe('SELECT 1');
  });

  it('lists the package tables and their columns', async () => {
    const tables = new Set((await db.rows(TABLES_SQL)).map((r) => r.t));
    for (const name of ['events', 'rules', 'hits', 'alerts', 'alert_events']) expect(tables.has(name), name).toBe(true);
  });

  it('counts only plain numbers as numeric, and sizes columns to their content', () => {
    for (const type of ['BIGINT', 'DOUBLE', 'DECIMAL(18,3)', 'UHUGEINT']) expect(numericType(type), type).toBe(true);
    for (const type of ['INTEGER[]', 'DOUBLE[]', 'VARCHAR', 'STRUCT(a INTEGER)']) expect(numericType(type), type).toBe(false);
    const columns = [{ name: 'title', type: 'VARCHAR' }, { name: 'n', type: 'BIGINT' }, { name: 'x', type: 'VARCHAR' }];
    expect(columnWidths(columns, [['Remote Thread Creation', '1', 'y'.repeat(200)], [null, '22', 'z']])).toEqual([24, 12, 60]);
  });

  it('keeps a negative number a number in the CSV, and guards a negative string', async () => {
    const result = await runQuery(send, "SELECT -5 AS n, '-5' AS s");
    const mask = result.columns.map((c) => numericType(c.type));
    expect(mask).toEqual([true, false]);
    expect(csvLine(result.rows[0], mask)).toBe("-5,'-5\r\n");
  });
});

describe('filters and sorts on the results', () => {
  /** What typing in the result columns' cells asks of the engine. */
  async function narrowed(text: string, cells: [number, string][], sort: { column: number; desc: boolean } | null = null): Promise<Narrowing> {
    const plain = await runQuery(send, text);
    const columns = consoleColumns(plain.columns);
    const schema = localSchema(columns);
    let filters = '';
    for (const [i, typed] of cells) {
      const result = applyLocalCell(filters, columns[i], typed, schema);
      if ('problem' in result) throw new Error(result.problem);
      filters = result.query;
    }
    return { filter: localWhere(filters, schema), order: sortClause(sort && { column: `c${sort.column}`, desc: sort.desc }, []) };
  }

  it('reads numbers as numbers and everything else as text', () => {
    expect(consoleColumns([{ name: 'n', type: 'BIGINT' }, { name: 't', type: 'TIMESTAMP' }, { name: 'l', type: 'VARCHAR[]' }])).toEqual([
      { name: 'c0', type: 'number' }, { name: 'c1', type: 'text' }, { name: 'c2', type: 'text' },
    ]);
  });

  it('wraps the query once, keeping its text one literal', () => {
    const columns = [{ name: 'a', type: 'INTEGER' }, { name: 'b', type: 'VARCHAR' }];
    expect(resultSql("SELECT 1 AS a, 'x' AS b", columns, 5, { filter: '"c0" >= 1', order: '"c1" DESC NULLS LAST' })).toBe(
      'SELECT CAST(c0 AS VARCHAR) AS c0, CAST(c1 AS VARCHAR) AS c1 FROM (SELECT * FROM (SELECT c0, CAST(c1 AS VARCHAR) AS c1 ' +
      "FROM query('SELECT 1 AS a, ''x'' AS b') AS _zl_q(c0, c1)) _zl_r WHERE \"c0\" >= 1 ORDER BY \"c1\" DESC NULLS LAST LIMIT 5) _zl_s",
    );
  });

  it('filters and sorts in the engine', async () => {
    const text = 'SELECT "Computer", "EventID" FROM events';
    const result = await runQuery(send, text, send, await narrowed(text, [[0, 'dc']], { column: 1, desc: true }));
    expect(result.rows).toEqual([['DC01', '4688'], ['DC01', '4634'], ['DC01', '4624']]);
  });

  it('sorts numbers as numbers, though it shows them as text', async () => {
    const text = 'SELECT range AS n FROM range(12)';
    expect((await runQuery(send, text, send, await narrowed(text, [], { column: 0, desc: true }))).rows.slice(0, 3)).toEqual([['11'], ['10'], ['9']]);
  });

  it('finds rows past the ten thousand first, which a filter over the shown rows would miss', async () => {
    const text = 'SELECT range AS n FROM range(20000)';
    const result = await runQuery(send, text, send, await narrowed(text, [[0, '>=15000']]));
    expect(result.rows).toHaveLength(5000);
    expect(result.rows[0]).toEqual(['15000']);
    expect(result.more).toBe(false);
  });

  it('filters timestamps and lists as the text the table shows', async () => {
    const text = "SELECT TIMESTAMP '2021-06-03 06:00:00' AS t, ['a', 'b'] AS l UNION ALL SELECT TIMESTAMP '2022-01-01 00:00:00', ['c']";
    expect((await runQuery(send, text, send, await narrowed(text, [[0, '2021-06']]))).rows).toEqual([['2021-06-03 06:00:00', '[a, b]']]);
    expect((await runQuery(send, text, send, await narrowed(text, [[1, 'c']]))).rows).toHaveLength(1);
  });

  it('skips DESCRIBE when knownColumns are supplied', async () => {
    const seen: string[] = [];
    const spy = (sql: string) => {
      seen.push(sql);
      return send(sql);
    };
    const first = await runQuery(spy, 'SELECT "Computer", "EventID" FROM events');
    expect(seen.some((s) => s.startsWith('DESCRIBE '))).toBe(true);
    seen.length = 0;
    const filtered = await runQuery(spy, 'SELECT "Computer", "EventID" FROM events', spy, { filter: `"c0" = 'DC01'`, order: '"c1" DESC NULLS LAST' }, first.columns);
    expect(seen.some((s) => s.startsWith('DESCRIBE '))).toBe(false);
    expect(filtered.rows).toEqual([['DC01', '4688'], ['DC01', '4634'], ['DC01', '4624']]);
  });

  it('keeps a filter value a value', async () => {
    const before = await events();
    const text = 'SELECT "Computer" FROM events';
    const result = await runQuery(send, text, send, await narrowed(text, [[0, "'); DROP TABLE events; --"]]));
    expect(result.rows).toEqual([]);
    expect(await events()).toBe(before);
  });
});

describe('the events of a result', () => {
  const result = (rows: (string | null)[][], more = false, name = '_zl_uid') => ({ columns: [{ name: 'x', type: 'VARCHAR' }, { name, type: 'BIGINT' }], rows, more });

  it('are the distinct ids of its _zl_uid column, in any letter case', () => {
    expect(eventIds(result([['a', '3'], ['b', '4294967297'], ['c', '3'], ['d', null]]))).toEqual({ column: 1, uids: [3, 4294967297] });
    expect(eventIds(result([['a', '3']], false, '_ZL_UID'))).toEqual({ column: 1, uids: [3] });
    expect(eventIds(result([['a', '3']], false, 'uid'))).toBeNull();
  });

  it('are refused, saying why, when they would not be the whole result', () => {
    expect(eventIds(result([['a', '3']], true))).toMatchObject({ column: 1, problem: expect.stringMatching(/more rows than shown/) });
    expect(eventIds(result(Array.from({ length: 1001 }, (_, i) => ['a', String(i)])))).toMatchObject({ problem: expect.stringMatching(/at most 1,000/) });
    expect(eventIds(result([['a', null]]))).toMatchObject({ problem: expect.stringMatching(/no event id/) });
    expect(eventIds(result([['a', 'x']]))).toMatchObject({ problem: expect.stringMatching(/not event ids/) });
  });
});
