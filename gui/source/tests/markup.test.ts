import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(import.meta.dirname, '..', 'src');
const components = readdirSync(SRC, { recursive: true, encoding: 'utf8' }).filter((name) => name.endsWith('.svelte'));

describe('component markup', () => {
  // Svelte trims the whitespace at the start of a block, so "rows{#if x} in" prints "rowsin".
  it('never opens a block with the space that separates two words', () => {
    const glued = components.flatMap((name) =>
      readFileSync(join(SRC, name), 'utf8')
        .split('\n')
        .flatMap((line, i) => (/[^\s>]\{#(if|each) [^{}]*\} +[^\s<]/.test(line) ? [`${name}:${i + 1}`] : [])),
    );
    expect(components.length).toBeGreaterThan(10);
    expect(glued).toEqual([]);
  });
});
