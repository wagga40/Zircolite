import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { LEVELS } from '../src/engine/levels';
import { compile } from '../src/search/compile';
import { hasFullText, parse } from '../src/search/parse';
import { SHORTCUTS, SYNTAX } from '../src/search/shortcuts';
import { SearchError, tokenize } from '../src/search/tokens';
import { type Fixture, openFixture, schema } from './fixture';

let db: Fixture;
beforeAll(async () => { db = await openFixture(); });
afterAll(() => db.close());

const run = (query: string) => db.uids(compile(parse(query), schema));
const A = 1, B = 2, CMD = 3, PS = 4294967297, OFF = 4294967298, PROC = 4294967299;

describe('tokenize', () => {
  it('reads fields, operators, quotes and keywords', () => {
    expect(tokenize('-EventID:>=4600 OR "a \\"b\\""').map((t) => [t.kind, t.text])).toEqual([
      ['minus', '-'], ['word', 'EventID'], ['colon', ':'], ['op', '>='], ['word', '4600'], ['or', 'OR'], ['quoted', 'a "b"'],
    ]);
  });

  it('keeps colons inside a value', () => {
    expect(tokenize('Image:C:\\x\\y.exe').map((t) => t.text)).toEqual(['Image', ':', 'C:\\x\\y.exe']);
  });

  it('keeps hyphens inside words', () => {
    expect(tokenize('a-b -c').map((t) => t.kind)).toEqual(['word', 'minus', 'word']);
  });

  it('keeps a lone backslash inside quotes', () => {
    expect(tokenize('"C:\\Windows\\x"').map((t) => t.text)).toEqual(['C:\\Windows\\x']);
    expect(tokenize('"a\\\\b \\"q\\""').map((t) => t.text)).toEqual(['a\\b "q"']);
  });

  it('keeps balanced parentheses inside an unquoted value', () => {
    expect(tokenize('Image:*foo(1).exe').map((t) => t.text)).toEqual(['Image', ':', '*foo(1).exe']);
    expect(tokenize('(Image:a OR Image:b)').map((t) => t.kind)).toEqual(
      ['lparen', 'word', 'colon', 'word', 'or', 'word', 'colon', 'word', 'rparen']);
  });

  it('reports an unclosed quote where it starts', () => {
    expect(() => tokenize('x "abc')).toThrowError(expect.objectContaining({ start: 2 }));
  });
});

describe('parse', () => {
  it('binds AND tighter than OR', () => {
    expect(parse('a b OR c')?.kind).toBe('or');
  });

  it.each([
    ['EventID:', /A value is expected/],
    ['(a OR b', /never closed/],
    ['a)', /no opening one/],
    ['OR a', /cannot start a term/],
    ['a OR', /OR needs a term on both sides/],
    [':x', /A field name is expected/],
    ['()', /empty/],
    ['Image:(a)', /parentheses around whole terms/],
  ])('rejects %s', (query, message) => {
    expect(() => parse(query)).toThrowError(message);
  });

  it('returns null for an empty query', () => {
    expect(parse('   ')).toBeNull();
  });

  it.each([['('.repeat(10000)], ['-('.repeat(10000)]])('refuses absurd nesting', (query) => {
    expect(() => parse(query)).toThrowError(SearchError);
    expect(() => parse(query)).toThrowError(/nests too deeply/);
  });

  it('tells a search of every field from field searches', () => {
    expect(hasFullText(null)).toBe(false);
    expect(hasFullText(parse('EventID:1 -host:DC01'))).toBe(false);
    expect(hasFullText(parse('"level":error'))).toBe(false);
    expect(hasFullText(parse('mimikatz'))).toBe(true);
    expect(hasFullText(parse('EventID:1 -powershell'))).toBe(true);
    expect(hasFullText(parse('(Image:*cmd* OR "net user") EventID:1'))).toBe(true);
  });

  it('accepts reasonable nesting', () => {
    expect(parse(`${'('.repeat(60)}a${')'.repeat(60)}`)).not.toBeNull();
  });

  it('memoizes the last parsed input and freezes the returned tree', () => {
    const first = parse('host:DC01 EventID:4624');
    expect(parse('host:DC01 EventID:4624')).toBe(first);
    expect(Object.isFrozen(first)).toBe(true);
    expect(parse('host:WS02')).not.toBe(first);
    expect(() => parse('(')).toThrowError(SearchError);
    expect(parse('host:WS02')).toEqual(parse('host:WS02'));
  });
});

describe('compile against DuckDB', () => {
  it.each<[string, number[]]>([
    ['EventID:4624', [A]],
    ['computer:dc01', [A, B, PROC]],
    ['EventID:>4600', [A, B, PROC]],
    ['EventID:1 OR EventID:400', [CMD, PS, OFF]],
    ['Image:*\\cmd.exe', [CMD]],
    ['powershell', [PS, OFF]],
    ['"100% it\'s"', [PS]],
    ['50_off', [OFF]],
    ['Image:*0_off*', [OFF]],
    ['Image:*5_off*', []],
    ['"it\'s \\"odd\\"":x', [PS]],
    ['"level":error', [OFF]],
    ['level:>=high', [PS]],
    ['level:<high', [A, CMD]],
    ['EventID:462*', [A]],
    ['Image:"C:\\Windows\\System32\\cmd.exe"', [CMD]],
    ['-rule:*powershell*', [A, B, CMD, OFF, PROC]],
    ['-host:ws02', [A, B, PROC]],
    ['level:informational', [A]],
    ['rule:*powershell*', [PS]],
    ['rule:r-logon', [A]],
    ['tactic:discovery', [CMD]],
    ['tactic:Initial_Access', [A]],
    ['tactic:"Privilege Escalation"', []],
    ['tactic:"Initial Access"', [A]],
    ['tactic:Persistence', [PS]],
    ['tactic:*access*', [A]],
    ['tactic:*s*', [A, CMD, PS]],
    ['tactic:defense-evasion', []],
    ['technique:T1059', [PS]],
    ['technique:t1033', [CMD]],
    ['host:WS02', [CMD, PS, OFF]],
    ['user:bob', [A]],
    ['(EventID:1 OR EventID:400) -host:ws02', []],
  ])('%s', async (query, expected) => {
    expect(await run(query)).toEqual(expected);
  });

  it('negation keeps events without the field', async () => {
    expect(await run('-Image:*cmd*')).toEqual([A, B, PS, OFF, PROC]);
  });

  it('literal matching ignores LIKE wildcards inside values', async () => {
    expect(await run('Image:"*cmd.exe"')).toEqual([]);
    expect(await run('CommandLine:*100%*')).toEqual([PS]);
  });

  it('injection attempts stay values', async () => {
    expect(await run('Computer:"x\' OR 1=1 --"')).toEqual([]);
    expect(await run("x' OR 1=1 --")).toEqual([]);
    expect(await run('"; DROP TABLE events; --"')).toEqual([]);
    expect(await db.rows('SELECT count(*) AS n FROM events')).toEqual([{ n: 6 }]);
  });

  it.each([
    ['nosuch:1', /No field named nosuch/],
    ['Comptuer:x', /did you mean Computer/],
    ['EventID:>abc', /needs a number/],
    ['Computer:>5', /holds text/],
    ['level:severe', /informational, low, medium, high, critical/],
    ['technique:1059', /T1234/],
    ['rule:>x', /only level and hour compare/],
    ['tactic:>=discovery', /only level and hour compare/],
    ['tactic:persistance', /No tactic named persistance; tactics are: reconnaissance, resource-development, .*, impact$/],
    ['tactic:*zzz*', /No tactic matches \*zzz\*; tactics are: reconnaissance, .*, impact$/],
    ['tactic:"*access*"', /No tactic named \*access\*/],
    ['technique:>=T1059', /only level and hour compare/],
  ])('explains %s', (query, message) => {
    expect(() => compile(parse(query), schema)).toThrowError(message);
  });

  it('locates an error on its term', () => {
    expect(() => compile(parse('nosuch:1'), schema)).toThrowError(expect.objectContaining({ start: 0, end: 8 }));
    expect(() => compile(parse('a EventID:>abc'), schema)).toThrowError(expect.objectContaining({ start: 2, end: 14 }));
  });

  it('expands a tactic wildcard against the package\'s list', () => {
    expect(compile(parse('tactic:*access*'), schema)).toContain(`list_has_any(r.tactics, ['initial-access', 'credential-access'])`);
    expect(compile(parse('tactic:"Privilege Escalation"'), schema)).toContain(`list_contains(r.tactics, 'privilege-escalation')`);
    expect(compile(parse('tactic:Defense_Evasion'), schema)).toContain(`list_contains(r.tactics, 'stealth')`);
  });

  it('every shortcut example compiles', () => {
    for (const shortcut of SHORTCUTS) expect(() => compile(parse(shortcut.example), schema)).not.toThrow();
  });

  it('an empty query matches everything', () => {
    expect(compile(null, schema)).toBe('TRUE');
  });

  it('keeps the level names in rank order', () => {
    expect(LEVELS).toEqual(['informational', 'low', 'medium', 'high', 'critical']);
  });
});

describe('the full-text index', () => {
  it.each([
    'powershell', '"100% it\'s"', '50_off', 'WS02', 'cmd*whoami', '"x\' OR 1=1"', 'DC01 -powershell', 'error', '"C:\\Tools"', 'ÀÉÎ',
  ])('the index finds exactly what the scan finds for %s', async (query) => {
    const tree = parse(query);
    expect(await db.uids(compile(tree, schema, { textIndex: true }))).toEqual(await db.uids(compile(tree, schema)));
  });

  it('reads the index only when told it is ready', () => {
    expect(compile(parse('powershell'), schema)).not.toContain('fulltext');
    expect(compile(parse('powershell'), schema, { textIndex: true })).toContain('FROM fulltext');
  });

  it('uses contains() for literal indexed bare words and avoids ESCAPE on single-segment field patterns', () => {
    expect(compile(parse('powershell'), schema, { textIndex: true })).toBe(
      `_zl_uid IN (SELECT _zl_uid FROM fulltext WHERE contains(_zl_text, lower('powershell')))`,
    );
    expect(compile(parse('50_off'), schema, { textIndex: true })).toBe(
      `_zl_uid IN (SELECT _zl_uid FROM fulltext WHERE contains(_zl_text, lower('50_off')))`,
    );
    expect(compile(parse('"C:\\Tools"'), schema, { textIndex: true })).toBe(
      `_zl_uid IN (SELECT _zl_uid FROM fulltext WHERE contains(_zl_text, lower('C:\\Tools')))`,
    );
    expect(compile(parse('50_off*'), schema, { textIndex: true })).toContain("LIKE lower('%50\\_off%%')");
    expect(compile(parse('50_off'), schema, {})).toContain("ESCAPE '\\'");
    expect(compile(parse('"C:\\Tools"'), schema, {})).toContain("ESCAPE '\\'");
    expect(compile(parse('Image:*cmd.exe'), schema)).not.toContain('ESCAPE');
    expect(compile(parse('Image:*50_off*'), schema)).toBe(`contains(lower("Image"), lower('50_off'))`);
    expect(compile(parse('Image:"C:\\\\Tools\\\\"*'), schema)).toBe(`prefix(lower("Image"), lower('C:\\Tools\\'))`);
    expect(compile(parse('Image:"C:\\\\Windows\\\\System32\\\\cmd.exe"'), schema)).toBe(
      `lower("Image") = lower('C:\\Windows\\System32\\cmd.exe')`,
    );
    expect(compile(parse('Image:*50_off*a'), schema)).toContain('ESCAPE');
  });

  it.each([
    'Image:"C:\\\\Windows\\\\System32\\\\cmd.exe"',
    'Image:"C:\\\\Windows\\\\"*',
    'Image:*\\cmd.exe',
    'Image:*50_off*',
    'Image:*5_off*',
    'CommandLine:*100%*',
    'CommandLine:*"it\'s"*',
    'CommandLine:*a%b*',
    '50_off',
    '"C:\\Tools"',
    '"100% it\'s"',
  ])('matches DuckDB semantics identically for %s', async (query) => {
    const tree = parse(query);
    expect(await db.uids(compile(tree, schema, { textIndex: true }))).toEqual(await db.uids(compile(tree, schema)));
  });
});

describe('rulekey', () => {
  let twins: Fixture;
  beforeAll(async () => {
    twins = await openFixture([
      `INSERT INTO rules VALUES (4, 'R-LOGON', 'R-LOGON', 'Case twin', 'low', 1, 'd', [], [], [], [], 'x.yml', 'match', 0)`,
      `INSERT INTO rules VALUES (5, 'r-*', 'r-*', 'Star key', 'low', 1, 'd', [], [], [], [], 'y.yml', 'match', 0)`,
      'INSERT INTO hits VALUES (4, 2), (5, 3)',
    ]);
  });
  afterAll(() => twins.close());
  const keyed = (query: string) => twins.uids(compile(parse(query), schema));

  it('matches one key exactly, ignoring case twins and wildcards', async () => {
    expect(await keyed('rulekey:r-logon')).toEqual([A]);
    expect(await keyed('rulekey:R-LOGON')).toEqual([B]);
    expect(await keyed('rulekey:"r-*"')).toEqual([CMD]);
    expect(await keyed('rulekey:r-*')).toEqual([CMD]);
    expect(await keyed('rulekey:r-lo')).toEqual([]);
  });

  it('refuses a level comparison', () => {
    expect(() => compile(parse('rulekey:>x'), schema)).toThrowError(/only level and hour compare/);
  });
});

describe('uids', () => {
  it.each<[string, number[]]>([
    ['uids:3', [CMD]],
    ['uids:3,4294967297', [CMD, PS]],
    ['uids:"3,4294967297,3"', [CMD, PS]],
    ['-uids:3,1', [B, PS, OFF, PROC]],
    ['uids:999', []],
  ])('%s', async (query, expected) => {
    expect(await run(query)).toEqual(expected);
  });

  it.each([
    ['a name', 'uids:x', /event ids/],
    ['an empty id', 'uids:3,,4', /event ids/],
    ['a negative id', 'uids:-3', /event ids/],
    ['a wildcard', 'uids:*', /event ids/],
    ['a comparison', 'uids:>3', /only level and hour compare/],
    ['an id past 2^53', 'uids:99999999999999999999', /event ids/],
    ['a star beside quotes', 'uids:*"3"*', /uids: matches one list of ids exactly/],
    ['1,001 ids', `uids:${Array.from({ length: 1001 }, (_, i) => i).join(',')}`, /at most 1,000/],
  ])('refuses %s', (_name, query, message) => {
    expect(() => compile(parse(query), schema)).toThrowError(message);
  });
});

describe('field contains', () => {
  it('reads a scan that starts with a wildcard from one shared table when asked', () => {
    const matches = { matches: true };
    expect(compile(parse('CommandLine:*whoami*'), schema)).toBe(`"CommandLine" ILIKE '%whoami%'`);
    expect(compile(parse('CommandLine:*whoami*'), schema, matches)).toBe(`_zl_uid IN (SELECT _zl_uid FROM events WHERE "CommandLine" ILIKE '%whoami%')`);
    expect(compile(parse('EventID:*62*'), schema, matches)).toBe(`_zl_uid IN (SELECT _zl_uid FROM events WHERE CAST("EventID" AS VARCHAR) ILIKE '%62%')`);
    expect(compile(parse('Image:*\\cmd.exe'), schema, matches)).toBe(
      `_zl_uid IN (SELECT _zl_uid FROM events WHERE suffix(lower("Image"), lower('\\cmd.exe')))`,
    );
    expect(compile(parse('Image:C:*'), schema, matches)).toBe(`"Image" ILIKE 'C:%'`);
    expect(compile(parse('EventID:4624'), schema, matches)).toBe('"EventID" = 4624');
  });

  it.each([
    'CommandLine:*whoami*', '-CommandLine:*whoami*', 'Image:*\\cmd.exe', 'Image:*50_off*', 'Image:*5_off*', 'CommandLine:*100%*',
    'CommandLine:*"it\'s"*', 'Computer:*s0*', '-Computer:*s0* Image:*system32*', 'host:*S0*', 'EventID:*6*',
  ])('finds the same events either way: %s', async (query) => {
    expect(await db.uids(compile(parse(query), schema, { matches: true }))).toEqual(await run(query));
  });
});

describe('a wildcard beside a quoted value', () => {
  const quotedValue = (query: string) => tokenize(query).filter((t) => t.kind === 'quoted').map((t) => [t.text, t.starBefore ?? false, t.starAfter ?? false]);

  it.each<[string, (string | boolean)[][]]>([
    ['CommandLine:*"net user"*', [['net user', true, true]]],
    ['Image:"C:\\\\Program Files\\\\"*', [['C:\\Program Files\\', false, true]]],
    ['F:*"x y"', [['x y', true, false]]],
    ['(F:*"a b"*)', [['a b', true, true]]],
    ['F:*"a" G:b', [['a', true, false]]],
    ['"x"* y', [['x', false, false]]],
  ])('reads %s', (query, expected) => {
    expect(quotedValue(query)).toEqual(expected);
  });

  it.each([
    ['Image:*"C:\\Windows*', ['Image', ':', '*"C:\\Windows*']],
    ['F:*"x"y', ['F', ':', '*"x"y']],
  ])('keeps %s an unquoted value, as before', (query, texts) => {
    expect(tokenize(query).map((t) => t.text)).toEqual(texts);
  });

  it('carries the wildcards on the term', () => {
    expect(parse('F:*"a b"*')).toEqual({
      kind: 'term', field: 'F', fieldQuoted: false, op: '=', value: 'a b', quoted: true, starBefore: true, starAfter: true, start: 0, end: 9,
    });
  });

  it.each<[string, number[]]>([
    ['CommandLine:*"enc SQBF"*', [PS]],
    ['CommandLine:*"cmd.exe /c"*', [CMD]],
    ['CommandLine:*"whoami"*', [CMD]],
    ['CommandLine:*"it\'s"', [PS]],
    ['Image:"C:\\\\Windows\\\\System32\\\\"*', [CMD, PS]],
    ['Image:*"\\\\System32\\\\"*', [CMD, PS]],
    ['CommandLine:*"100% it"*', [PS]],
    ['CommandLine:*"0_o"*', []],
    ['EventID:*"62"*', [A]],
    ['-CommandLine:*"enc SQBF"*', [A, B, CMD, OFF, PROC]],
    ['rule:*"Encoded Power"*', [PS]],
    ['host:*"S0"*', [CMD, PS, OFF]],
    ['tactic:*"initial acc"*', [A]],
  ])('%s', async (query, expected) => {
    expect(await run(query)).toEqual(expected);
  });

  it('is in the syntax help, and every help example compiles', () => {
    expect(SYNTAX.some((row) => row.pattern.includes('*"'))).toBe(true);
    for (const row of SYNTAX) expect(() => compile(parse(row.pattern), schema), row.pattern).not.toThrow();
  });

  it('still matches quote marks written as escapes', () => {
    expect(compile(parse('Image:*"\\"a\\""*'), schema)).toContain("'%\"a\"%'");
  });

  it.each([
    ['EventID:>*"5"', /compares numbers/],
    ['rulekey:*"r-enc"*', /rulekey: matches one key exactly/],
    ['technique:*"T1059"', /technique: matches/],
    ['weekday:"mon"*', /weekday: matches/],
    ['hour:*"5"', /hour: matches/],
    ['level:*"high"', /level: matches/],
  ])('refuses %s', (query, message) => {
    expect(() => compile(parse(query), schema)).toThrowError(message);
  });
});

describe('an unclosed quote', () => {
  it('explains how to end a value with a backslash', () => {
    expect(() => tokenize('Image:"C:\\dir\\"')).toThrowError(/write \\\\ to end a value with a backslash/);
    expect(() => tokenize('Image:"abc')).toThrowError(/^This quote is never closed$/);
  });
});

describe('weekday and hour', () => {
  it('select by UTC weekday and hour, and keep events without a time out of a match', async () => {
    // 2021-06-03 is a Thursday; every timed fixture event is on it.
    expect(await db.uids(compile(parse('weekday:thu'), schema))).toEqual([1, 2, 3, 4294967297, 4294967299]);
    expect(await db.uids(compile(parse('weekday:4'), schema))).toEqual([1, 2, 3, 4294967297, 4294967299]);
    expect(await db.uids(compile(parse('weekday:monday'), schema))).toEqual([]);
    expect(await db.uids(compile(parse('hour:>=7'), schema))).toEqual([4294967297, 4294967299]);
    expect(await db.uids(compile(parse('hour:6'), schema))).toEqual([1, 2, 3]);
  });

  it('keeps events without a time when negated, like every field', async () => {
    expect(await db.uids(compile(parse('-hour:6'), schema))).toEqual([4294967297, 4294967298, 4294967299]);
  });

  it('refuses what is not a weekday or an hour', () => {
    expect(() => compile(parse('weekday:funday'), schema)).toThrow(/monday to sunday/);
    expect(() => compile(parse('weekday:>=1'), schema)).toThrow(/matches exactly/);
    expect(() => compile(parse('hour:24'), schema)).toThrow(/0 to 23/);
    expect(() => compile(parse('hour:x'), schema)).toThrow(/0 to 23/);
  });
});
