import * as duckdb from '@duckdb/duckdb-wasm';
import { blobToDataUrl, type ChunkStore, gunzip, gunzipBytes } from './chunks';
import type { BootStep } from '../ui/loading';
import { hasExploreTable, type Manifest, type PackageFile } from './manifest';

export interface Engine {
  db: duckdb.AsyncDuckDB;
  conn: duckdb.AsyncDuckDBConnection;
}

const TABLES = ['events', 'rules', 'hits', 'alerts', 'alert_events'] as const;
const WASM_URL = 'https://zircolite.local/duckdb-eh.wasm';
// DuckDB-WASM takes the instantiateStreaming() path for non-data: URLs. Intercepting
// this synthetic URL in the worker avoids a 44 MiB base64 round-trip and releases the
// transferred buffer as soon as the Response is handed off, with zero network access.
const WASM_SHIM = `"use strict";(()=>{let b=null,w=null;const f=globalThis.fetch;globalThis.addEventListener('message',e=>{const d=e.data;if(d&&typeof d==='object'&&d.__zl_wasm){e.stopImmediatePropagation();b=d.__zl_wasm;if(w){const r=w;w=null;r(b);}}},true);globalThis.fetch=function(u,o){const s=typeof u==='string'?u:u&&(u.url||u.href);if(s===${JSON.stringify(WASM_URL)}){if(b!==null){const x=b;b=null;return Promise.resolve(new Response(x,{status:200,headers:{'Content-Type':'application/wasm'}}));}return new Promise(r=>{w=x=>{b=null;r(new Response(x,{status:200,headers:{'Content-Type':'application/wasm'}}));};});}return f.call(this,u,o);};})();\n`;

function find(manifest: Pick<Manifest, 'files'>, name: string): PackageFile {
  const file = manifest.files.find((entry) => entry.name === name);
  if (file === undefined) throw new Error(`the package has no ${name}`);
  return file;
}

export async function openTables(
  manifest: Pick<Manifest, 'files'>,
  read: (file: PackageFile) => Promise<Uint8Array>,
  register: (name: string, bytes: Uint8Array) => Promise<void>,
  query: (sql: string) => Promise<unknown>,
): Promise<void> {
  const tables = hasExploreTable(manifest) ? [...TABLES, 'explore'] : TABLES;
  for (const table of tables) {
    const file = find(manifest, `${table}.parquet`);
    await register(file.name, await read(file));
    if (table === 'explore') {
      await query("CREATE VIEW explore AS SELECT *, file_row_number AS _zl_pos FROM read_parquet('explore.parquet', file_row_number=true)");
    } else {
      await query(`CREATE VIEW ${table} AS SELECT * FROM read_parquet('${file.name}')`);
    }
  }
}

export async function bootEngine(manifest: Manifest, store: ChunkStore, step: (label: BootStep) => void, loaded: (source: string) => void): Promise<Engine> {
  const [wasmBuf, workerBlob, extensionBlob] = await Promise.all([
    gunzipBytes(store.take(find(manifest, 'duckdb-eh.wasm.gz'))),
    gunzip(store.take(find(manifest, 'duckdb-browser-eh.worker.js.gz')), 'text/javascript'),
    gunzip(store.take(find(manifest, 'parquet.duckdb_extension.wasm.gz')), 'application/wasm'),
  ]);
  const workerUrl = URL.createObjectURL(new Blob([WASM_SHIM, workerBlob], { type: 'text/javascript' }));
  const worker = new Worker(workerUrl);
  const db = new duckdb.AsyncDuckDB(new duckdb.VoidLogger(), worker);
  // Overlap reading events.parquet with WASM compilation. Attach a catch handler so a
  // failed instantiate() cannot trigger an unhandled rejection before openTables awaits it.
  const eventsFile = find(manifest, 'events.parquet');
  const eventsPromise = store.readBytes(eventsFile, loaded);
  eventsPromise.catch(() => {});
  // A worker that fails to start never answers, so instantiate() would wait
  // forever; its error events must end the wait instead.
  let fail: (reason: Error) => void = () => {};
  const failed = new Promise<never>((_, reject) => {
    fail = reject;
  });
  const onError = (event: ErrorEvent) => fail(new Error(`the query engine's worker failed to start${event.message ? `: ${event.message}` : ''}`));
  const onMessageError = () => fail(new Error("the query engine's worker sent a message the page could not read"));
  worker.addEventListener('error', onError);
  worker.addEventListener('messageerror', onMessageError);
  try {
    worker.postMessage({ __zl_wasm: wasmBuf }, [wasmBuf]);
    await Promise.race([db.instantiate(WASM_URL), failed]);
  } catch (error) {
    worker.terminate();
    throw error;
  } finally {
    worker.removeEventListener('error', onError);
    worker.removeEventListener('messageerror', onMessageError);
    URL.revokeObjectURL(workerUrl);
  }
  step('Loading Parquet support');
  const conn = await db.connect();
  // DuckDB-WASM fetches Parquet support from extensions.duckdb.org. A data:
  // repository ending in '#' turns the path it appends into a fragment, so the
  // copy shipped in the package is loaded instead, offline.
  const extension = await blobToDataUrl(extensionBlob);
  await conn.query(`SET custom_extension_repository = '${extension}#'`);
  await conn.query('LOAD parquet');
  // Parquet is loaded from the package; any other extension would be fetched
  // from the repository set above and fail confusingly, so stop autoloading.
  await conn.query('SET parquet_metadata_cache = true; SET autoinstall_known_extensions = false; SET autoload_known_extensions = false');
  step('Opening the data');
  await openTables(
    manifest,
    (file) => (file.name === eventsFile.name ? eventsPromise : store.readBytes(file, loaded)),
    (name, bytes) => db.registerFileBuffer(name, bytes),
    (sql) => conn.query(sql),
  );
  return { db, conn };
}
