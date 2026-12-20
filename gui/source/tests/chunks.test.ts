import { afterEach, describe, expect, it, vi } from 'vitest';
import { ChunkStore, decodeBase64, gunzip } from '../src/engine/chunks';
import type { PackageFile } from '../src/engine/manifest';

const file = (name: string, chunks: number, bytes: number): PackageFile =>
  ({ name, kind: 'data', bytes, sha256: '', chunks: Array.from({ length: chunks }, (_, i) => `data/${name}.${i}.js`) });

function mockScriptLoader(deliver: (store: ChunkStore, source: string) => void) {
  const created: { src: string; onload?: () => void; onerror?: () => void; remove: () => void }[] = [];
  const doc = {
    createElement: () => ({ src: '', remove() {} }),
    head: {
      appendChild(el: { src: string; onload?: () => void; onerror?: () => void; remove: () => void }) {
        created.push(el);
        queueMicrotask(() => {
          try {
            deliver(activeStore as ChunkStore, el.src);
            el.onload?.();
          } catch {
            el.onerror?.();
          }
        });
      },
    },
  };
  let activeStore: ChunkStore | null = null;
  vi.stubGlobal('document', doc);
  return (store: ChunkStore) => {
    activeStore = store;
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('decodeBase64', () => {
  it('decodes with and without the native decoder', () => {
    expect(Array.from(decodeBase64('AP8='))).toEqual([0, 255]);
    const native = (Uint8Array as unknown as { fromBase64?: unknown }).fromBase64;
    (Uint8Array as unknown as { fromBase64?: unknown }).fromBase64 = undefined;
    try {
      expect(Array.from(decodeBase64('AP8='))).toEqual([0, 255]);
    } finally {
      (Uint8Array as unknown as { fromBase64?: unknown }).fromBase64 = native;
    }
  });
});

describe('ChunkStore', () => {
  it('reassembles chunks that arrive out of order', async () => {
    const store = new ChunkStore();
    store.add('a', 1, btoa('def'));
    store.add('a', 0, btoa('abc'));
    expect(await store.take(file('a', 2, 6)).text()).toBe('abcdef');
  });

  it('hands the engine contiguous bytes in sequence and releases the decoded chunks', () => {
    for (const parts of [[], ['abc'], ['abc', 'd', 'ef']]) {
      const store = new ChunkStore();
      const f = file('a', parts.length, parts.join('').length);
      for (let i = parts.length - 1; i >= 0; i--) store.add('a', i, btoa(parts[i]));
      expect(new TextDecoder().decode(store.takeBytes(f))).toBe(parts.join(''));
      if (parts.length) expect(() => store.takeBytes(f)).toThrow(/did not load/);
    }
  });

  it('reports a chunk that is not base64 as the cause', () => {
    const store = new ChunkStore();
    store.add('a', 0, '***not base64***');
    expect(() => store.take(file('a', 1, 3))).toThrow(/a: chunk 0 could not be decoded/);
  });

  it('refuses a file with a chunk missing', () => {
    const store = new ChunkStore();
    store.add('a', 1, btoa('def'));
    expect(() => store.take(file('a', 2, 6))).toThrow(/chunk 0 of 2/);
  });

  it('refuses a file of the wrong size', () => {
    const store = new ChunkStore();
    store.add('a', 0, btoa('abc'));
    expect(() => store.take(file('a', 1, 4))).toThrow(/3 bytes loaded, 4 listed/);
  });

  it('assembles empty, single-chunk, and multi-chunk files via readBytes without extra copies', async () => {
    for (const parts of [[], ['hello'], ['abcd', 'efgh', 'ij'], ['abc', 'd', 'ef']]) {
      const store = new ChunkStore();
      const total = parts.reduce((sum, part) => sum + part.length, 0);
      const f = file('ev.parquet', parts.length, total);
      const bind = mockScriptLoader((s, source) => {
        const seq = Number(source.split('.').at(-2));
        s.add(f.name, seq, btoa(parts[seq]));
      });
      bind(store);
      const loaded: string[] = [];
      const bytes = await store.readBytes(f, (source) => loaded.push(source));
      expect(new TextDecoder().decode(bytes)).toBe(parts.join(''));
      expect(loaded).toHaveLength(parts.length);
    }
  });

  it('handles out-of-order uniform multi-chunk delivery and loadBlob', async () => {
    const store = new ChunkStore();
    const parts = ['AAAA', 'BBBB', 'CC'];
    const f = file('out.parquet', 3, 10);
    const seqOrder = [2, 0, 1];
    let idx = 0;
    const bind = mockScriptLoader((s) => {
      const seq = seqOrder[idx++];
      s.add(f.name, seq, btoa(parts[seq]));
    });
    bind(store);
    const bytes = await store.readBytes(f, () => {});
    expect(new TextDecoder().decode(bytes)).toBe('AAAABBBBCC');

    const blobStore = new ChunkStore();
    bind(blobStore);
    idx = 0;
    const blob = await blobStore.loadBlob(f, () => {}, 'application/octet-stream');
    expect(await blob.text()).toBe('AAAABBBBCC');
  });

  it('uses setFromBase64 directly on the preallocated buffer when available', async () => {
    const proto = Uint8Array.prototype as unknown as { setFromBase64?: (text: string) => { read: number; written: number } };
    const original = proto.setFromBase64;
    const calls: string[] = [];
    proto.setFromBase64 = function (this: Uint8Array, text: string) {
      calls.push(text);
      const raw = atob(text);
      for (let i = 0; i < raw.length; i++) this[i] = raw.charCodeAt(i);
      return { read: text.length, written: raw.length };
    };
    try {
      const store = new ChunkStore();
      const parts = ['1234', '5678', '90'];
      const f = file('native.parquet', 3, 10);
      const bind = mockScriptLoader((s, source) => {
        const seq = Number(source.split('.').at(-2));
        s.add(f.name, seq, btoa(parts[seq]));
      });
      bind(store);
      const bytes = await store.readBytes(f, () => {});
      expect(new TextDecoder().decode(bytes)).toBe('1234567890');
      expect(calls.length).toBeGreaterThanOrEqual(2);
    } finally {
      if (original === undefined) delete proto.setFromBase64;
      else proto.setFromBase64 = original;
    }
  });
});

describe('gunzip', () => {
  it('restores gzip data', async () => {
    const packed = await new Response(new Blob(['hello']).stream().pipeThrough(new CompressionStream('gzip'))).blob();
    expect(await (await gunzip(packed, 'text/plain')).text()).toBe('hello');
  });
});
