import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { str } from '../src/engine/sql';
import { compile } from '../src/search/compile';
import { appendRaw, appendTerm, chips, completionAt, editable, fieldSuggestions, fieldTerm, lookupField, quoteValue, removeSpan, removeSpans, shownQuery } from '../src/search/edit';
import { parse } from '../src/search/parse';
import { type Fixture, openFixture, schema } from './fixture';

let db: Fixture;
beforeAll(async () => { db = await openFixture(); });
afterAll(() => db.close());

describe('appendTerm', () => {
  it.each([
    ['', 'Computer', 'DC01', false, 'Computer:"DC01"'],
    ['powershell', 'Computer', 'DC01', true, 'powershell -Computer:"DC01"'],
    ['a OR b', 'EventID', '1', false, '(a OR b) EventID:"1"'],
    ['', 'level', 'error', false, '"level":"error"'],
    ['', '-x', 'v', false, '"-x":"v"'],
    ['', 'OR', 'v', false, '"OR":"v"'],
    ['', 'AND', 'v', true, '-"AND":"v"'],
    ['', 'it\'s "odd"', 'x\\y', false, '"it\'s \\"odd\\"":"x\\\\y"'],
  ])('appends to %j', (query, field, value, negate, expected) => {
    expect(appendTerm(query, field, value, negate)).toBe(expected);
  });

  it('appends a prepared term, wrapping a top-level OR', () => {
    expect(appendRaw('a OR b', 'rule:"x"')).toBe('(a OR b) rule:"x"');
    expect(appendRaw('  ', 'rule:"x"')).toBe('rule:"x"');
  });

  it.each<[string, string, number]>([
    ['Image', 'C:\\Windows\\System32\\cmd.exe', 3],
    ['EventID', '4624', 1],
    ['CommandLine', 'powershell -enc SQBFAFgA 100% it\'s', 4294967297],
    ['level', 'error', 4294967298],
    ['it\'s "odd"', 'x', 4294967297],
  ])('round-trips %s', async (field, value, uid) => {
    expect(await db.uids(compile(parse(appendTerm('', field, value, false)), schema))).toEqual([uid]);
  });
});

describe('chips and removeSpan', () => {
  it('lists top-level field terms', () => {
    const query = 'host:DC01 -EventID:4634 powershell';
    expect(chips(query)).toEqual([
      { label: 'host: DC01', negated: false, start: 0, end: 9 },
      { label: 'EventID: 4634', negated: true, start: 10, end: 23 },
    ]);
    expect(removeSpan(query, 10, 23)).toBe('host:DC01 powershell');
  });

  it('keeps the spacing inside quoted values', () => {
    expect(removeSpan('a:"x  y" b:1', 9, 12)).toBe('a:"x  y"');
  });

  it('returns no chips for a query that does not parse', () => {
    expect(chips('host:"open')).toEqual([]);
  });

  it('shows a same-field OR group as one chip', () => {
    const query = 'a (Image:"cmd.exe" OR image:"powershell.exe") -(User:x OR User:y)';
    expect(chips(query)).toEqual([
      { label: 'Image: cmd.exe or powershell.exe', negated: false, start: 2, end: 45 },
      { label: 'User: x or y', negated: true, start: 46, end: 65 },
    ]);
  });

  it('labels a wildcard beside quotes as written', () => {
    expect(chips('CommandLine:*"net user"* Image:"C:\\\\x\\\\"* a:"b c"').map((c) => c.label)).toEqual([
      'CommandLine: *"net user"*', 'Image: "C:\\\\x\\\\"*', 'a: b c',
    ]);
  });

  it('shortens a long OR group', () => {
    expect(chips('(F:a OR F:b OR F:c OR F:d OR F:e)')[0].label).toBe('F: a, b and 3 more');
    expect(chips('(F:a OR F:b OR F:c)')[0].label).toBe('F: a or b or c');
  });

  it.each([
    ['(Image:a OR User:b)'],
    ['(Image:a OR Image:>3)'],
    ['(Image:a OR "Image":b)'],
    ['(Image:a OR Image:b x)'],
  ])('gives no chip to the group %j', (query) => {
    expect(chips(query)).toEqual([]);
  });
});

describe('removeSpans', () => {
  it.each<[string, [number, number][], string]>([
    ['A AND Image:x', [[6, 13]], 'A'],
    ['Image:x AND A', [[0, 7]], 'A'],
    ['A AND B AND C', [[6, 7]], 'A AND C'],
    ['A AND B AND C', [[6, 7], [12, 13]], 'A'],
    ['A AND B AND C', [[0, 1], [6, 7]], 'C'],
    ['A B C', [[2, 3]], 'A C'],
    ['A AND "x AND y"', [[6, 15]], 'A'],
  ])('cuts %j at %j', (query, spans, expected) => {
    expect(removeSpans(query, spans)).toBe(expected);
    expect(() => parse(expected)).not.toThrow();
  });

  it('cuts plainly when the query does not tokenize', () => {
    expect(removeSpans('A AND b:"open', [[0, 1]])).toBe('AND b:"open');
  });
});

describe('completion', () => {
  it('completes field names and shortcuts', () => {
    expect(completionAt('Comp', 4)).toEqual({ kind: 'field', prefix: 'Comp', start: 0, end: 4 });
    expect(fieldSuggestions('comp', schema)).toEqual(['Computer']);
    expect(fieldSuggestions('ho', schema)).toEqual(['hour', 'host']);
  });

  it('ranks prefix matches before substring matches and caps at 12 by default', () => {
    const bigSchema = Object.create(schema) as typeof schema;
    Object.defineProperty(bigSchema, 'fields', {
      value: [
        { name: 'ParentCommandLine', key: 'parentcommandline', type: 'VARCHAR', count: 1 },
        { name: 'CommandLine', key: 'commandline', type: 'VARCHAR', count: 1 },
        ...Array.from({ length: 15 }, (_, i) => ({ name: `FieldLine${i}`, key: `fieldline${i}`, type: 'VARCHAR' as const, count: 1 })),
      ],
    });
    expect(fieldSuggestions('comm', bigSchema)).toEqual(['CommandLine', 'ParentCommandLine']);
    expect(fieldSuggestions('line', bigSchema)).toHaveLength(12);
    expect(fieldSuggestions('line', bigSchema)).toContain('CommandLine');
    expect(fieldSuggestions('line', bigSchema)).toContain('ParentCommandLine');
  });

  it('completes values after a field', () => {
    expect(completionAt('Computer:DC', 11)).toEqual({ kind: 'value', field: 'Computer', prefix: 'DC', start: 9, end: 11 });
    expect(completionAt('Computer:', 9)).toEqual({ kind: 'value', field: 'Computer', prefix: '', start: 9, end: 9 });
  });

  it('suggests a field that shares a shortcut name quoted', () => {
    const found = fieldSuggestions('lev', schema);
    expect(found).toContain('level');
    expect(found).toContain('"level"');
  });

  it('names the field whose values a completion looks up, and nothing otherwise', () => {
    expect(lookupField(completionAt('Computer:DC', 11))).toBe('Computer');
    expect(lookupField(completionAt('Computer:DC Image:', 18))).toBe('Image');
    expect(lookupField(completionAt('Comp', 4))).toBeNull();
    expect(lookupField(completionAt('Computer:DC ', 12))).toBeNull();
  });

  it('stays quiet after a space', () => {
    expect(completionAt('Computer:DC01 ', 14)).toBeNull();
  });
});

describe('line breaks', () => {
  it('a query holding CR or LF is not editable in the search box', () => {
    expect(editable('Computer:"DC01" powershell')).toBe(true);
    expect(editable('')).toBe(true);
    expect(editable('Computer:"a\nb"')).toBe(false);
    expect(editable('Message:"a\rb"')).toBe(false);
    expect(editable('Message:"a\r\nb" x')).toBe(false);
  });

  it('shows each line break as one mark', () => {
    expect(shownQuery('a:"x\r\ny\nz\rw"')).toBe('a:"x⏎y⏎z⏎w"');
    expect(shownQuery('a:"x\n\ny"')).toBe('a:"x⏎⏎y"');
    expect(shownQuery('plain')).toBe('plain');
  });

  it('removing the chip of a value with line breaks leaves the rest exact', () => {
    const query = 'Computer:"a\nb" EventID:1';
    const [chip] = chips(query);
    expect(removeSpan(query, chip.start, chip.end)).toBe('EventID:1');
  });
});

describe('filtering by a rule', () => {
  it('matches a rule whose title holds quotes and a backslash', async () => {
    const title = 'Odd "quoted" \\ rule';
    const fx = await openFixture([
      `INSERT INTO rules VALUES (9, 'r-odd', '', ${str(title)}, 'low', 1, 'd', [], [], [], [], 'o.yml', 'match', 0)`,
      'INSERT INTO hits VALUES (9, 2)',
    ]);
    try {
      expect(await fx.uids(compile(parse(appendRaw('', `rule:${quoteValue(title)}`)), schema))).toEqual([2]);
    } finally {
      fx.close();
    }
  });

  it('matches the same rule by its key', async () => {
    const title = 'Odd "quoted" \\ rule';
    const fx = await openFixture([
      `INSERT INTO rules VALUES (9, ${str(title)}, '', ${str(title)}, 'low', 1, 'd', [], [], [], [], 'o.yml', 'match', 0)`,
      'INSERT INTO hits VALUES (9, 2)',
    ]);
    try {
      expect(await fx.uids(compile(parse(appendRaw('', `rulekey:${quoteValue(title)}`)), schema))).toEqual([2]);
    } finally {
      fx.close();
    }
  });
});

describe('one exact field term', () => {
  it('quotes the value and any field name the parser would misread', () => {
    expect(fieldTerm('Computer', 'DC01')).toBe('Computer:"DC01"');
    expect(fieldTerm('level', 'x')).toBe('"level":"x"');
    expect(fieldTerm('Image', 'C:\\a "b"', true)).toBe('-Image:"C:\\\\a \\"b\\""');
  });
});
