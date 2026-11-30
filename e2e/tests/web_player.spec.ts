// createPlayer contract (JauntOptions): a host may answer null until the
// user opts in; the engine keeps asking while the media file's first chunk
// has not been processed, and stops once it went by — a player created then
// could never start (its head is gone) and the transfer is unaffected.
// Writes below the picked folder are held so the test controls that moment.
import { test, expect, type Browser, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { rootDir } from './paths';
import { CHUNK, openUnit, unit, unitJoin, unitWrite } from './unit';

const FIXTURE = join(rootDir, 'fixtures', 'video-faststart.mp4');

/** Receiver whose chunk writes from `gateChunk` on wait for `u.open()`;
 *  the player factory answers null until the test sets `u.optIn`. */
async function receiver(browser: Browser, gateChunk: number): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await openUnit(
    page,
    `
    await u.pick('picked');
    const gate = Promise.withResolvers();
    u.open = gate.resolve;
    const limit = ${gateChunk} * ${CHUNK};
    u.hooks.beforeWrite = async (op) => {
      if (op && op.type === 'write' && op.position >= limit) await gate.promise;
    };
    u.optIn = false;
    u.factoryCalls = 0;
    u.recorder = null;
    u.playerFactory = () => {
      if (!u.optIn) return null;
      u.factoryCalls++;
      const p = { pushes: 0, considerHead() {}, push() { this.pushes++; }, finish() {}, isActive() { return true; } };
      u.recorder = p;
      return p;
    };
    `,
  );
  return page;
}

async function stageVideo(browser: Browser): Promise<{ page: Page; blob1: string; passphrase: string }> {
  const page = await (await browser.newContext()).newPage();
  await openUnit(page);
  await unitWrite(page, 'in/video.mp4', new Uint8Array(readFileSync(FIXTURE)));
  await unit(page, async (u) => {
    const file = await (await (await u.path('in')).getFileHandle('video.mp4')).getFile();
    await u.jaunt.send([new File([file], 'video-faststart.mp4', { type: 'video/mp4' })], { gzip: 'off' });
  });
  return { page, blob1: await unit(page, (u) => u.blobOut.at(-1) ?? ''), passphrase: await unit(page, (u) => u.hook.passphrase) };
}

test('opting in after pairing still starts playback while the head is still to be processed', async ({ browser }) => {
  const { page: sender, blob1, passphrase } = await stageVideo(browser);
  const recv = await receiver(browser, 0);
  await unit(sender, async (u, blob) => u.jaunt.process(blob, ''), await unitJoin(recv, blob1, passphrase));
  // manifest in, asked once and refused, first chunk held on disk
  await expect.poll(() => unit(recv, (u) => u.writes), { timeout: 30_000 }).toBeGreaterThan(1);
  await expect.poll(() => unit(recv, (u) => u.playerAsk), { timeout: 10_000 }).toBeGreaterThanOrEqual(1);
  expect(await unit(recv, (u) => u.factoryCalls)).toBe(0);
  // the user opts in; the disk frees: the player gets the head and streams
  await unit(recv, (u) => {
    u.optIn = true;
    u.open();
  });
  await expect.poll(() => unit(recv, (u) => u.hook.files[0]?.verified), { timeout: 120_000 }).toBe(true);
  const st = await unit(recv, (u) => ({ calls: u.factoryCalls, pushes: u.recorder?.pushes ?? 0 }));
  expect(st.calls).toBe(1);
  expect(st.pushes).toBeGreaterThan(1);
});

test('opting in only after the head went by: no player is created, the transfer is unaffected', async ({ browser }) => {
  const { page: sender, blob1, passphrase } = await stageVideo(browser);
  const recv = await receiver(browser, 1);
  await unit(sender, async (u, blob) => u.jaunt.process(blob, ''), await unitJoin(recv, blob1, passphrase));
  // chunk 0 processed without a player; chunk 1 (and the rest) held
  await expect.poll(() => unit(recv, (u) => u.hook.queuedBytes), { timeout: 30_000 }).toBeGreaterThan(0);
  const asks = await unit(recv, (u) => u.playerAsk);
  await unit(recv, (u) => {
    u.optIn = true;
    u.open();
  });
  await expect.poll(() => unit(recv, (u) => u.hook.files[0]?.verified), { timeout: 120_000 }).toBe(true);
  const st = await unit(recv, (u) => ({ calls: u.factoryCalls, asks: u.playerAsk }));
  expect(st.calls).toBe(0);
  expect(st.asks).toBe(asks);
});
