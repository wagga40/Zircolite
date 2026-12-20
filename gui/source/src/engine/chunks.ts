import type { PackageFile } from './manifest';

type Bytes = Uint8Array<ArrayBuffer>;
type SetFromBase64 = (value: string) => { read: number; written: number };

interface DirectFile {
  file: PackageFile;
  target: Bytes | null;
  chunkSize: number | null;
  seen: Set<number>;
  bytesLoaded: number;
  early: Map<number, Bytes> | null;
}

function base64ByteLength(text: string): number | null {
  if (text.length === 0) return 0;
  if (text.length % 4 !== 0) return null;
  const pad = text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0;
  return (text.length / 4) * 3 - pad;
}

export function decodeBase64(text: string): Bytes {
  const native = (Uint8Array as unknown as { fromBase64?: (value: string) => Bytes }).fromBase64;
  if (native) return native(text);
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Chunks as the package's scripts deliver them, reassembled per file. */
export class ChunkStore {
  private readonly parts = new Map<string, Bytes[]>();
  private readonly direct = new Map<string, DirectFile>();
  // A chunk script's callback cannot throw to the loader, so a bad chunk is
  // remembered here and reported when its file is taken.
  private readonly broken = new Map<string, Error>();

  add(name: string, sequence: number, text: string): void {
    const target = this.direct.get(name);
    if (target !== undefined) {
      if (this.broken.has(name)) return;
      try {
        this.addDirect(target, sequence, text);
      } catch (error) {
        this.rememberError(name, sequence, error);
      }
      return;
    }
    this.addPart(name, sequence, text);
  }

  private addPart(name: string, sequence: number, text: string): void {
    let list = this.parts.get(name);
    if (list === undefined) {
      list = [];
      this.parts.set(name, list);
    }
    try {
      list[sequence] = decodeBase64(text);
    } catch (error) {
      this.rememberError(name, sequence, error);
    }
  }

  private rememberError(name: string, sequence: number, error: unknown): void {
    if (!this.broken.has(name)) {
      const reason = error instanceof Error ? error.message : String(error);
      this.broken.set(name, new Error(`${name}: chunk ${sequence} could not be decoded (${reason})`));
    }
  }

  private expectedLength(direct: DirectFile, sequence: number): number {
    const chunkSize = direct.chunkSize as number;
    const offset = sequence * chunkSize;
    return sequence === direct.file.chunks.length - 1 ? direct.file.bytes - offset : chunkSize;
  }

  private fallbackToParts(direct: DirectFile, sequence: number, chunk: Bytes): void {
    const parts: Bytes[] = [];
    if (direct.target !== null && direct.chunkSize !== null) {
      const count = direct.file.chunks.length;
      for (const s of direct.seen) {
        const start = s * direct.chunkSize;
        const end = s === count - 1 ? direct.file.bytes : start + direct.chunkSize;
        parts[s] = direct.target.slice(start, end);
      }
    }
    if (direct.early !== null) {
      for (const [s, bytes] of direct.early) parts[s] = bytes;
    }
    parts[sequence] = chunk;
    this.direct.delete(direct.file.name);
    this.parts.set(direct.file.name, parts);
  }

  private addDirect(direct: DirectFile, sequence: number, text: string): void {
    const count = direct.file.chunks.length;
    if (!Number.isInteger(sequence) || sequence < 0 || sequence >= count) {
      this.fallbackToParts(direct, sequence, decodeBase64(text));
      return;
    }
    if (direct.target === null) {
      const chunk = decodeBase64(text);
      if (sequence !== 0) {
        if (direct.early === null) direct.early = new Map();
        direct.early.set(sequence, chunk);
        return;
      }
      if (chunk.length === 0 || chunk.length >= direct.file.bytes) {
        this.fallbackToParts(direct, 0, chunk);
        return;
      }
      const buffer = new Uint8Array(direct.file.bytes);
      buffer.set(chunk, 0);
      direct.target = buffer;
      direct.chunkSize = chunk.length;
      direct.seen.add(0);
      direct.bytesLoaded = chunk.length;
      if (direct.early !== null) {
        for (const [s, earlyBytes] of direct.early) {
          const expected = this.expectedLength(direct, s);
          if (expected < 0 || earlyBytes.length !== expected || s * direct.chunkSize + earlyBytes.length > direct.file.bytes) {
            this.fallbackToParts(direct, s, earlyBytes);
            return;
          }
          buffer.set(earlyBytes, s * direct.chunkSize);
          direct.seen.add(s);
          direct.bytesLoaded += earlyBytes.length;
        }
        direct.early = null;
      }
      return;
    }
    const expected = this.expectedLength(direct, sequence);
    const offset = sequence * (direct.chunkSize as number);
    if (direct.seen.has(sequence) || expected < 0 || offset + expected > direct.file.bytes) {
      this.fallbackToParts(direct, sequence, decodeBase64(text));
      return;
    }
    const view = direct.target.subarray(offset, offset + expected);
    const nativeSet = (view as unknown as { setFromBase64?: SetFromBase64 }).setFromBase64;
    if (nativeSet && base64ByteLength(text) === expected) {
      const result = nativeSet.call(view, text);
      if (result.written === expected && result.read === text.length) {
        direct.seen.add(sequence);
        direct.bytesLoaded += expected;
        return;
      }
    }
    const chunk = decodeBase64(text);
    if (chunk.length !== expected) {
      this.fallbackToParts(direct, sequence, chunk);
      return;
    }
    direct.target.set(chunk, offset);
    direct.seen.add(sequence);
    direct.bytesLoaded += chunk.length;
  }

  private takeDirect(file: PackageFile): Bytes | null {
    const direct = this.direct.get(file.name);
    if (direct === undefined) return null;
    const problem = this.broken.get(file.name);
    this.direct.delete(file.name);
    this.broken.delete(file.name);
    if (problem !== undefined) throw problem;
    for (let i = 0; i < file.chunks.length; i++) {
      if (!direct.seen.has(i)) throw new Error(`${file.name}: chunk ${i} of ${file.chunks.length} did not load`);
    }
    if (direct.bytesLoaded !== file.bytes) throw new Error(`${file.name}: ${direct.bytesLoaded} bytes loaded, ${file.bytes} listed`);
    return direct.target;
  }

  private takeParts(file: PackageFile): Bytes[] {
    const list = this.parts.get(file.name) ?? [];
    const problem = this.broken.get(file.name);
    this.parts.delete(file.name);
    this.broken.delete(file.name);
    if (problem !== undefined) throw problem;
    for (let i = 0; i < file.chunks.length; i++) {
      if (list[i] === undefined) throw new Error(`${file.name}: chunk ${i} of ${file.chunks.length} did not load`);
    }
    if (list.length !== file.chunks.length) throw new Error(`${file.name}: ${list.length} chunks loaded, ${file.chunks.length} listed`);
    const size = list.reduce((sum, bytes) => sum + bytes.length, 0);
    if (size !== file.bytes) throw new Error(`${file.name}: ${size} bytes loaded, ${file.bytes} listed`);
    return list;
  }

  /** Engine assets need a Blob for decompression, data URLs or worker scripts. */
  take(file: PackageFile, type = 'application/octet-stream'): Blob {
    return new Blob(this.takeParts(file), { type });
  }

  /** DuckDB takes ownership of a contiguous buffer. Avoid a Blob copy and a subsequent arrayBuffer copy. */
  takeBytes(file: PackageFile): Bytes {
    const parts = this.takeParts(file);
    if (parts.length === 1) return parts[0];
    const bytes = new Uint8Array(file.bytes);
    let offset = 0;
    for (const part of parts) {
      bytes.set(part, offset);
      offset += part.length;
    }
    return bytes;
  }

  async readBytes(file: PackageFile, loaded: (source: string) => void): Promise<Bytes> {
    const useDirect = file.chunks.length > 1 && file.bytes > 0;
    if (useDirect) {
      this.direct.set(file.name, { file, target: null, chunkSize: null, seen: new Set(), bytesLoaded: 0, early: null });
    }
    try {
      await loadScripts(file.chunks, loaded);
      const assembled = this.takeDirect(file);
      return assembled ?? this.takeBytes(file);
    } catch (error) {
      this.direct.delete(file.name);
      this.parts.delete(file.name);
      this.broken.delete(file.name);
      throw error;
    }
  }

  async loadBlob(file: PackageFile, loaded: (source: string) => void, type = 'application/octet-stream'): Promise<Blob> {
    try {
      await loadScripts(file.chunks, loaded);
      return this.take(file, type);
    } catch (error) {
      this.parts.delete(file.name);
      this.broken.delete(file.name);
      throw error;
    }
  }
}

export function loadScript(source: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = source;
    script.onload = () => {
      script.remove();
      resolve();
    };
    script.onerror = () => {
      script.remove();
      reject(new Error(`${source} could not be loaded; extract the whole archive before opening index.html`));
    };
    document.head.appendChild(script);
  });
}

export async function loadScripts(sources: string[], loaded: (source: string) => void, concurrency = 6): Promise<void> {
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < sources.length) {
      const source = sources[next++];
      try {
        await loadScript(source);
        loaded(source);
      } catch (error) {
        next = sources.length;
        throw error;
      }
    }
  };
  // Let scripts already in flight finish before the caller releases this file's decoded chunks.
  const results = await Promise.allSettled(Array.from({ length: Math.min(concurrency, sources.length) }, worker));
  for (const result of results) if (result.status === 'rejected') throw result.reason;
}

export async function gunzipBytes(blob: Blob): Promise<ArrayBuffer> {
  const stream = blob.stream().pipeThrough(new DecompressionStream('gzip'));
  return new Response(stream).arrayBuffer();
}

export async function gunzip(blob: Blob, type: string): Promise<Blob> {
  return new Blob([await gunzipBytes(blob)], { type });
}

export function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(reader.error ?? new Error('the engine could not be read'));
    reader.readAsDataURL(blob);
  });
}
