// Shared helpers for the filejaunt web e2e specs: deterministic PRNG file
// creation inside the page, blob exchange between pages, polling on __fj.

import { type Page, expect } from '@playwright/test';
import { createHash } from 'node:crypto';

export const APP = '/filejaunt.html';

/** Same mulberry-style fill used in-page and in-Node (deterministic bytes). */
export const PRNG_FILL_SRC = `(seed, arr) => {
  let s = seed >>> 0;
  for (let i = 0; i < arr.length; i++) {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    arr[i] = (t ^ (t >>> 14)) & 0xff;
  }
}`;

export function prngFill(seed: number, len: number): Uint8Array {
  const arr = new Uint8Array(len);
  const fill = eval(`(${PRNG_FILL_SRC})`) as (s: number, a: Uint8Array) => void;
  fill(seed, arr);
  return arr;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Deterministic pseudo-random file on the sender's #file-input. */
export async function attachRandomFile(page: Page, name: string, size: number, seed: number): Promise<string> {
  return (await attachRandomFiles(page, [{ name, size, seed }]))[0];
}

/** Several deterministic pseudo-random files in one #file-input change (one
 *  session). Returns their sha256 in order. */
export async function attachRandomFiles(
  page: Page,
  specs: { name: string; size: number; seed: number }[],
): Promise<string[]> {
  const handle = await page.evaluateHandle(
    ({ specs, src }) => {
      const fill = eval(`(${src})`) as (s: number, a: Uint8Array) => void;
      const dt = new DataTransfer();
      for (const { name, size, seed } of specs) {
        const arr = new Uint8Array(size);
        fill(seed, arr);
        dt.items.add(new File([arr], name));
      }
      return dt;
    },
    { specs, src: PRNG_FILL_SRC },
  );
  await page.$eval(
    '#file-input',
    (el, dt) => {
      (el as HTMLInputElement).files = (dt as unknown as DataTransfer).files;
      el.dispatchEvent(new Event('change', { bubbles: true }));
    },
    handle,
  );
  return specs.map(({ size, seed }) => sha256Hex(prngFill(seed, size)));
}

/** Attach an existing file (Node-side bytes) to the sender's #file-input. */
export async function attachFile(page: Page, name: string, mime: string, bytes: Uint8Array): Promise<void> {
  const handle = await page.evaluateHandle(
    ({ name, mime, bytes }) => {
      const file = new File([new Uint8Array(bytes)], name, { type: mime });
      const dt = new DataTransfer();
      dt.items.add(file);
      return dt;
    },
    { name, mime, bytes: bytes as unknown as number[] },
  );
  await page.$eval(
    '#file-input',
    (el, dt) => {
      (el as HTMLInputElement).files = (dt as unknown as DataTransfer).files;
      el.dispatchEvent(new Event('change', { bubbles: true }));
    },
    handle,
  );
}
/** Repetitive CSV (compressible) built in-page; returns the exact content hash. */
export async function attachCsvFile(page: Page, name: string, approxSize: number): Promise<{ sha: string; size: number }> {
  return page.evaluate(
    ({ name, approxSize }) => {
      const rows: string[] = [];
      let total = 0;
      const pad = 'x'.repeat(64);
      for (let i = 0; total < approxSize; i++) {
        const row = `${i},${i * i},${i * 7},${pad}\n`;
        rows.push(row);
        total += row.length;
      }
      const text = rows.join('');
      const file = new File([text], name, { type: 'text/csv' });
      const dt = new DataTransfer();
      dt.items.add(file);
      const input = document.querySelector('#file-input') as HTMLInputElement;
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      const buf = new Uint8Array(text.length);
      for (let i = 0; i < text.length; i++) buf[i] = text.charCodeAt(i) & 0xff;
      const p = crypto.subtle
        .digest('SHA-256', buf)
        .then((d) => [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join(''))
        .then((sha) => ({ sha, size: file.size }));
      return p;
    },
    { name, approxSize },
  );
}

export async function fj(page: Page): Promise<any> {
  return page.evaluate(() => (window as unknown as { __fj: unknown }).__fj);
}

export async function waitForState(page: Page, state: string, timeout = 60_000): Promise<void> {
  await expect
    .poll(async () => (await fj(page)).state, { timeout })
    .toBe(state);
}

export async function waitForBlob1(page: Page, timeout = 90_000): Promise<string> {
  await expect
    .poll(async () => (await fj(page)).blob1 as string, { timeout })
    .toBeTruthy();
  return (await fj(page)).blob1;
}

/** Receiver: paste blob-1 + passphrase and press Process; returns blob-2(+answer). */
export async function receiverProcess(page: Page, blob1: string, passphrase: string): Promise<string> {
  await page.fill('#pass-in', passphrase);
  await page.fill('#blob-in', blob1);
  await page.click('#process');
  await expect
    .poll(async () => page.inputValue('#blob-out'), { timeout: 60_000 })
    .not.toBe('');
  return page.inputValue('#blob-out');
}

/** Sender: paste blob-2 (with answer) and press Process. */
export async function senderAccept(page: Page, blobOut: string): Promise<void> {
  await page.fill('#blob-in', blobOut);
  await page.click('#process');
}

export async function startSender(page: Page): Promise<void> {
  await page.goto('/filejaunt?e2e=1');
  await page.click('#btn-send');
}

export async function startReceiver(page: Page): Promise<void> {
  await page.goto('/filejaunt?e2e=1');
  await page.click('#btn-recv');
}

export async function expectVerifiedFile(page: Page, index: number, sha: string, timeout = 180_000): Promise<void> {
  await expect
    .poll(
      async () => {
        const f = (await fj(page)).files[index];
        return f ? `${f.verified}|${f.sha256}` : 'missing';
      },
      { timeout },
    )
    .toBe(`true|${sha}`);
}

/** Assert no CSP violations / console errors / page errors were logged. */
export function watchConsole(page: Page): string[] {
  const problems: string[] = [];
  page.on('console', (m) => {
    // Firefox's own FaviconLoader asks for /favicon.ico and trips img-src —
    // a browser-internal request, not the app fetching anything.
    if (m.type() === 'error' && !m.text().includes('FaviconLoader')) {
      problems.push(`console.error: ${m.text()}`);
    }
  });
  page.on('pageerror', (e) => problems.push(`pageerror: ${String(e)}`));
  return problems;
}

// -- receiver-side private storage (OPFS + IndexedDB), read from the page ----

type OpfsRoot = { getDirectory(): Promise<FileSystemDirectoryHandle> };

/** Entry names directly under the page's private storage root ("name/" for directories). */
export async function opfsEntries(page: Page): Promise<string[]> {
  return page.evaluate(async () => {
    const root = await (navigator.storage as unknown as OpfsRoot).getDirectory();
    const names: string[] = [];
    for await (const e of root.values()) names.push(e.kind === 'directory' ? `${e.name}/` : e.name);
    return names.sort();
  });
}

/** Bytes of a file in the page's private storage ("dir/sub/name"); null when absent. */
export async function opfsRead(page: Page, path: string): Promise<Buffer | null> {
  const bytes = await page.evaluate(async (path) => {
    const root = await (navigator.storage as unknown as OpfsRoot).getDirectory();
    let dir = root;
    const parts = path.split('/');
    const name = parts.pop() ?? '';
    try {
      for (const part of parts) dir = await dir.getDirectoryHandle(part);
      const file = await (await dir.getFileHandle(name)).getFile();
      return [...new Uint8Array(await file.arrayBuffer())];
    } catch (e) {
      if ((e as DOMException).name === 'NotFoundError') return null;
      throw e;
    }
  }, path);
  return bytes && Buffer.from(bytes);
}

/** SHA-256 (hex) of a file in the page's private storage, digested in the
 *  page: a 24 MiB file must never cross the protocol as a JSON number[]. */
export async function opfsSha256(page: Page, path: string): Promise<string | null> {
  return page.evaluate(async (path) => {
    const root = await (navigator.storage as unknown as OpfsRoot).getDirectory();
    let dir = root;
    const parts = path.split('/');
    const name = parts.pop() ?? '';
    try {
      for (const part of parts) dir = await dir.getDirectoryHandle(part);
      const file = await (await dir.getFileHandle(name)).getFile();
      const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
      return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
    } catch (e) {
      if ((e as DOMException).name === 'NotFoundError') return null;
      throw e;
    }
  }, path);
}

/** Bytes [offset, offset+len) of a file in the page's private storage (chunk
 *  slices only: the caller checks what a snapshot claims without pulling the
 *  whole file across the protocol). */
export async function opfsSlice(page: Page, path: string, offset: number, len: number): Promise<Buffer | null> {
  const bytes = await page.evaluate(
    async ({ path, offset, len }) => {
      const root = await (navigator.storage as unknown as OpfsRoot).getDirectory();
      let dir = root;
      const parts = path.split('/');
      const name = parts.pop() ?? '';
      try {
        for (const part of parts) dir = await dir.getDirectoryHandle(part);
        const file = await (await dir.getFileHandle(name)).getFile();
        return [...new Uint8Array(await file.slice(offset, offset + len).arrayBuffer())];
      } catch (e) {
        if ((e as DOMException).name === 'NotFoundError') return null;
        throw e;
      }
    },
    { path, offset, len },
  );
  return bytes && Buffer.from(bytes);
}

export async function opfsWrite(page: Page, path: string, bytes: Uint8Array): Promise<void> {
  await page.evaluate(
    async ({ path, bytes }) => {
      const root = await (navigator.storage as unknown as OpfsRoot).getDirectory();
      let dir = root;
      const parts = path.split('/');
      const name = parts.pop() ?? '';
      for (const part of parts) dir = await dir.getDirectoryHandle(part, { create: true });
      const w = await (await dir.getFileHandle(name, { create: true })).createWritable();
      await w.write(new Uint8Array(bytes));
      await w.close();
    },
    { path, bytes: bytes as unknown as number[] },
  );
}

function idbAll(page: Page, op: 'keys' | 'get' | 'put', args: { key: string; value?: string }): Promise<unknown> {
  return page.evaluate(
    ({ op, args }) => {
      const { promise, resolve, reject } = Promise.withResolvers<unknown>();
      const req = indexedDB.open('filejaunt', 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains('sessions')) req.result.createObjectStore('sessions');
      };
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const db = req.result;
        const store = db.transaction('sessions', op === 'put' ? 'readwrite' : 'readonly').objectStore('sessions');
        const r = op === 'keys' ? store.getAllKeys() : op === 'get' ? store.get(args.key) : store.put(args.value, args.key);
        r.onsuccess = () => {
          db.close();
          resolve(op === 'keys' ? (r.result as IDBValidKey[]).map(String) : r.result);
        };
        r.onerror = () => {
          db.close();
          reject(r.error);
        };
      };
      return promise;
    },
    { op, args },
  );
}

/** Keys of the IndexedDB store holding session snapshots. */
export async function idbKeys(page: Page): Promise<string[]> {
  return (await idbAll(page, 'keys', { key: '' })) as string[];
}

/** Raw snapshot record for `sid` (null when absent). */
export async function idbGet(page: Page, key: string): Promise<string | null> {
  return (await idbAll(page, 'get', { key })) as string | null;
}

export async function idbPut(page: Page, key: string, value: string): Promise<void> {
  await idbAll(page, 'put', { key, value });
}
