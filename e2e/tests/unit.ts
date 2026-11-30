// Engine-level e2e harness. A synthetic host page imports the built library
// (web/dist/fj.js, served by the Playwright webServer) and exposes one Jaunt
// to the test; its host hooks (consent, player, storage) and the page's
// WebRTC are the test's to script. The page is fulfilled through
// page.route, so it needs no file in dist and no test knobs in main.ts.
import { expect, type Page } from '@playwright/test';
import { PRNG_FILL_SRC } from './helpers';

export const UNIT = '/unit.html';
export const CHUNK = 16384;

/** What the page records for the test (`window.__unit`). */
export interface UnitState {
  ready: boolean;
  error?: string;
  hook: {
    state: string;
    files: { name: string; progress: number; wireBytes: number; verified?: boolean; sha256?: string; removed?: boolean }[];
    queuedBytes: number;
    wireBytes: number;
    sid: string;
    passphrase: string;
    code: string;
    blob1: string;
    log: string[];
    lastActions: Record<string, unknown>[];
    receipts: unknown[];
  };
  jaunt: {
    setRole(role: 'sender' | 'receiver'): void;
    send(files: File[], opts?: Record<string, unknown>): Promise<void>;
    process(blob: string, passphrase: string): Promise<void>;
    setDir(dir: unknown): Promise<void>;
    restart(): Promise<void>;
    destroy(): void;
    togglePause(id: number): Promise<void>;
    cancel(id: number): Promise<void>;
  };
  logs: string[];
  states: string[];
  steps: string[];
  paths: unknown[];
  blobOut: string[];
  downloads: string[];
  filesAdded: unknown[];
  /** consent answers: true / false / 'defer' (until consentWaiters resolve) */
  consent: true | false | 'defer';
  consents: { files: number; totalBytes: number; collisions: string[]; hidden: string[] }[];
  consentWaiters: ((answer: boolean) => void)[];
  playerFactory: (() => unknown) | null;
  playerAsk: number;
  /** storage proxies of the picked folder */
  writes: number;
  hooks: { noMove?: boolean; beforeWrite?: (op: unknown) => Promise<void> };
  path(name: string): Promise<unknown>;
  pick(name: string, opts?: { noMove?: boolean }): Promise<void>;
  sendFile(spec: { name: string; size: number; seed: number }): Promise<{ sha: string; size: number }>;
  pcs: FakePC[];
  /** (fake WebRTC) refuse the next offer the engine applies. */
  failNextOffer?(): void;
}

export interface FakeChannel {
  label: string;
  readyState: string;
  sent: number[];
  lastSent: ArrayBuffer | null;
  throwOnSend: boolean;
  open(): void;
  deliver(data: ArrayBuffer): void;
}

export interface FakePC {
  channels: FakeChannel[];
  connectionState: string;
  /** Set before a pairing: the next remote description is refused. */
  failRemoteDescription: boolean;
  announce(label: string): FakeChannel;
  setState(state: string): void;
}

interface Unit extends Window {
  __unit: UnitState;
  __revokeObjectURL: string[];
}

/** The host every unit page starts from; `params` is the page query. */
const HOST = `
  const ask = (k) => params.get(k);
  u.logs = []; u.states = []; u.steps = []; u.paths = []; u.blobOut = []; u.downloads = [];
  u.consents = []; u.consent = true; u.consentWaiters = [];
  u.playerFactory = null; u.playerAsk = 0; u.filesAdded = [];
  u.writes = 0; u.hooks = {};
  u.path = async (name) => {
    const root = await navigator.storage.getDirectory();
    let d = root;
    for (const part of name.split('/').filter(Boolean)) d = await d.getDirectoryHandle(part, { create: true });
    return d;
  };
  // the "picked folder" is a private directory, optionally proxied: every
  // write goes through hooks.beforeWrite, and noMove hides the rename
  const wrapFile = (fh, hooks) => ({
    kind: 'file',
    name: fh.name,
    getFile: () => fh.getFile(),
    ...(fh.move && !hooks.noMove ? { move: (n) => fh.move(n) } : {}),
    createWritable: async (opts) => {
      const w = await fh.createWritable(opts);
      return {
        write: async (op) => {
          u.writes++;
          if (hooks.beforeWrite) await hooks.beforeWrite(op);
          return w.write(op);
        },
        close: () => w.close(),
      };
    },
  });
  const wrapDir = (d, hooks) => ({
    kind: 'directory',
    name: d.name,
    getDirectoryHandle: async (n, o) => wrapDir(await d.getDirectoryHandle(n, o), hooks),
    getFileHandle: async (n, o) => wrapFile(await d.getFileHandle(n, o), hooks),
    removeEntry: (n, o) => d.removeEntry(n, o),
    values: () => d.values(),
  });
  u.pick = async (name, opts = {}) => {
    const hooks = (u.hooks = { noMove: !!opts.noMove });
    await u.jaunt.setDir(wrapDir(await u.path(name), hooks));
  };
  u.sendFile = async ({ name, size, seed }) => {
    const fill = eval(${JSON.stringify(`(${PRNG_FILL_SRC})`)});
    const bytes = new Uint8Array(size);
    fill(seed, bytes);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    const sha = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
    await u.jaunt.send([new File([bytes], name)], { gzip: 'off' });
    return { sha, size };
  };
  u.jaunt = await Jaunt.create({
    getRelay: ask('relay') ? () => ask('relay') : undefined,
    connectTimeoutMs: Number(ask('conntimeout')) || undefined,
    createPlayer: () => {
      u.playerAsk++;
      return u.playerFactory ? u.playerFactory() : null;
    },
    events: {
      log: (l) => u.logs.push(l),
      state: (s) => u.states.push(s),
      step: (s) => u.steps.push(s),
      blobOut: (b) => u.blobOut.push(b),
      path: (p) => u.paths.push(p),
      files: () => {},
      filesAdded: (e) => u.filesAdded.push(e),
      text: () => {},
      download: (name) => u.downloads.push(name),
      confirmReceive: (info) => {
        u.consents.push(info);
        if (u.consent === 'defer') {
          const { promise, resolve } = Promise.withResolvers();
          u.consentWaiters.push(resolve);
          return promise;
        }
        return Promise.resolve(u.consent !== false);
      },
    },
  });
  u.hook = u.jaunt.hook;
  window.__fj = u.hook;
`;

/** Open the synthetic host. `init` runs after the Jaunt exists; `query` adds
 *  page parameters; the e2e gate (`?e2e=1`, passphrase in the hook) is on
 *  unless `e2e` is false. */
export async function openUnit(page: Page, init = '', query = '', e2e = true): Promise<void> {
  await page.route(`**${UNIT}*`, (route) =>
    route.fulfill({
      contentType: 'text/html',
      body: `<!doctype html><meta charset="utf-8"><title>filejaunt unit</title>
<video id="video" class="hide"></video>
<script type="module">
import { Jaunt, StreamPlayer } from '/fj.js';
const params = new URLSearchParams(location.search);
const u = (window.__unit = { ready: false });
const revoked = (window.__revokeObjectURL = []);
const realRevoke = URL.revokeObjectURL.bind(URL);
URL.revokeObjectURL = (url) => { revoked.push(url); return realRevoke(url); };
try {
${HOST}
${init}
} catch (e) {
  u.error = String(e);
}
u.ready = true;
</script>`,
    }),
  );
  await page.goto(`${UNIT}?${e2e ? 'e2e=1&' : ''}${query}`);
  await waitUnitReady(page);
  const error = await unit(page, (u) => u.error);
  if (error) throw new Error(`unit page failed to start: ${error}`);
}

/** Run `fn(u, arg)` in the page with `u` = `window.__unit`. The function
 *  travels as source: it must not close over anything from the test. */
export async function unit<A, T>(page: Page, fn: (u: UnitState, arg: A) => T | Promise<T>, arg?: A): Promise<T> {
  const call = `(([u, arg]) => (${fn.toString()})(u, arg))([window.__unit, ${JSON.stringify(arg ?? null)}])`;
  return (await page.evaluate(call)) as T;
}

/** Resolve once the page's host finished starting (also after a reload). */
export async function waitUnitReady(page: Page): Promise<void> {
  await page.waitForFunction(() => (window as unknown as Unit).__unit?.ready === true);
}

/** Replace WebRTC with controllable fakes: channels open, fail and deliver
 *  only when the test says so, and nothing is sent anywhere. */
export async function fakeWebrtc(page: Page): Promise<void> {
  await page.evaluate(() => {
    const sdp = (o: string) => `v=0\r\no=- ${o} 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n`;
    class FakeChannel extends EventTarget {
      binaryType = 'blob';
      bufferedAmount = 0;
      bufferedAmountLowThreshold = 0;
      readyState = 'connecting';
      onopen: (() => void) | null = null;
      onmessage: ((e: { data: ArrayBuffer }) => void) | null = null;
      onerror: (() => void) | null = null;
      sent: number[] = [];
      lastSent: ArrayBuffer | null = null;
      throwOnSend = false;
      constructor(public label: string) {
        super();
      }
      send(data: ArrayBuffer) {
        if (this.throwOnSend) throw new Error('fake channel broken');
        this.sent.push(data.byteLength);
        this.lastSent = data.slice(0);
      }
      open() {
        this.readyState = 'open';
        this.onopen?.();
      }
      deliver(data: ArrayBuffer) {
        this.onmessage?.({ data });
      }
      close() {
        this.readyState = 'closed';
      }
    }
    class FakePC extends EventTarget {
      static all: unknown[] = [];
      connectionState = 'new';
      iceGatheringState = 'complete';
      localDescription: { type: string; sdp: string } | null = null;
      static failRemoteDescription = false;
      ondatachannel: ((e: { channel: InstanceType<typeof FakeChannel> }) => void) | null = null;
      channels: InstanceType<typeof FakeChannel>[] = [];
      constructor() {
        super();
        FakePC.all.push(this);
      }
      createDataChannel(label: string) {
        const ch = new FakeChannel(label);
        this.channels.push(ch);
        return ch;
      }
      async createOffer() {
        return { type: 'offer', sdp: sdp('offer') };
      }
      async createAnswer() {
        return { type: 'answer', sdp: sdp('answer') };
      }
      async setLocalDescription(d: { type: string; sdp: string }) {
        this.localDescription = d;
      }
      async setRemoteDescription() {
        if (FakePC.failRemoteDescription) {
          FakePC.failRemoteDescription = false;
          throw new Error('bad offer');
        }
      }
      async getStats() {
        // one selected host pair, so the engine's path badge has something to report
        return new Map([
          ['pair', { id: 'pair', type: 'candidate-pair', selected: true, nominated: true, state: 'succeeded', localCandidateId: 'l', remoteCandidateId: 'r' }],
          ['l', { id: 'l', type: 'local-candidate', candidateType: 'host', address: '127.0.0.1', port: 1 }],
          ['r', { id: 'r', type: 'remote-candidate', candidateType: 'host', address: '127.0.0.1', port: 2 }],
        ]);
      }
      close() {
        this.connectionState = 'closed';
      }
      announce(label: string) {
        const ch = new FakeChannel(label);
        this.channels.push(ch);
        this.ondatachannel?.({ channel: ch });
        return ch;
      }
      setState(state: string) {
        this.connectionState = state;
        this.dispatchEvent(new Event('connectionstatechange'));
      }
    }
    const w = window as unknown as { RTCPeerConnection: unknown; __unit: UnitState };
    w.RTCPeerConnection = FakePC;
    w.__unit.failNextOffer = () => {
      FakePC.failRemoteDescription = true;
    };
    w.__unit.pcs = FakePC.all as unknown[];
  });
}

/** Receiver: join with blob-1 and the passphrase; resolves with blob-2. */
export async function unitJoin(page: Page, blob1: string, passphrase: string): Promise<string> {
  const before = await unit(page, (u) => u.blobOut.length);
  await unit(
    page,
    async (u, { blob1, passphrase }) => {
      u.jaunt.setRole('receiver');
      await u.jaunt.process(blob1, passphrase);
    },
    { blob1, passphrase },
  );
  await expect.poll(() => unit(page, (u) => u.blobOut.length), { timeout: 60_000 }).toBeGreaterThan(before);
  return unit(page, (u) => u.blobOut.at(-1) ?? '');
}

/** Names directly below a private directory. Chromium keeps a `.crswap`
 *  sidecar next to every file with an open writable; those are left out
 *  unless `sidecars` is set. */
export async function unitDirNames(page: Page, path: string, sidecars = false): Promise<string[]> {
  return unit(
    page,
    async (u, { path, sidecars }) => {
      const names: string[] = [];
      for await (const e of (await u.path(path)).values()) {
        if (sidecars || !e.name.endsWith('.crswap')) names.push(e.name);
      }
      return names.sort();
    },
    { path, sidecars },
  );
}

/** Bytes of a file below a private directory; null when absent. */
export async function unitRead(page: Page, path: string): Promise<Buffer | null> {
  const bytes = await unit(page, async (u, path) => {
    const parts = path.split('/');
    const name = parts.pop() ?? '';
    let dir = await u.path(parts.join('/'));
    try {
      const file = await (await dir.getFileHandle(name)).getFile();
      return [...new Uint8Array(await file.arrayBuffer())];
    } catch (e) {
      if (e.name === 'NotFoundError') return null;
      throw e;
    }
  }, path);
  return bytes && Buffer.from(bytes);
}

export async function unitWrite(page: Page, path: string, bytes: Uint8Array | number[]): Promise<void> {
  // `unit` passes args through JSON: a typed array serialises as an object,
  // so send a plain number array and rebuild the bytes in the page
  await unit(
    page,
    async (u, { path, bytes }) => {
      const parts = path.split('/');
      const name = parts.pop() ?? '';
      const dir = await u.path(parts.join('/'));
      const w = await (await dir.getFileHandle(name, { create: true })).createWritable();
      await w.write(new Uint8Array(bytes));
      await w.close();
    },
    { path, bytes: Array.from(bytes) },
  );
}

/** SHA-256 of a file below a private directory, digested in the page. */
export async function unitSha(page: Page, path: string): Promise<string | null> {
  return unit(page, async (u, path) => {
    const parts = path.split('/');
    const name = parts.pop() ?? '';
    const dir = await u.path(parts.join('/'));
    try {
      const file = await (await dir.getFileHandle(name)).getFile();
      const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
      return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch (e) {
      if (e.name === 'NotFoundError') return null;
      throw e;
    }
  }, path);
}
