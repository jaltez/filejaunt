// Receiver flow control. The browser keeps delivering frames while the
// pipeline waits on a slow disk (or a consent prompt): above the high-water
// mark the receiver asks the sender to stop, below the low-water mark to go
// on — the receiver's heap stays bounded and the transfer still completes.
import { test, expect, type Browser, type Page } from '@playwright/test';
import { openUnit, unit, unitDirNames, unitJoin, unitSha, waitUnitReady, CHUNK } from './unit';

const MiB = 1 << 20;
/** QUEUE_HIGH_BYTES in web/src/engine.ts (256 chunks of 16 KiB). */
const HIGH = 256 * CHUNK;
const SIZE = 48 * MiB;

/** Sender unit page, one big file staged; resolves with its digest. */
async function stagedSender(browser: Browser): Promise<{ page: Page; sha: string }> {
  const page = await (await browser.newContext()).newPage();
  await openUnit(page);
  const { sha } = await unit(page, async (u, spec) => u.sendFile(spec), { name: 'big.bin', size: SIZE, seed: 0x5eed });
  return { page, sha };
}

/** Receiver unit page writing into `picked/`, every chunk write held until
 *  `u.open()`; a reload leaves the folder in place. */
async function gatedReceiver(browser: Browser): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await openUnit(
    page,
    `
    await u.pick('picked');
    const gate = Promise.withResolvers();
    u.gate = gate.promise;
    u.open = () => { u.gate = null; gate.resolve(); };
    u.hooks.beforeWrite = async (op) => { if (u.gate && op && op.type === 'write') await u.gate; };
    `,
  );
  return page;
}

test('queue cap pauses the sender and releases it once drained', async ({ browser }) => {
  const { page: sender, sha } = await stagedSender(browser);
  const receiver = await gatedReceiver(browser);
  const blob1 = await unit(sender, (u) => u.blobOut.at(-1) ?? '');
  const passphrase = await unit(sender, (u) => u.hook.passphrase);
  await unit(sender, async (u, blob) => u.jaunt.process(blob, ''), await unitJoin(receiver, blob1, passphrase));

  // the disk is stuck: the queue reaches the high-water mark and the sender stops
  await expect.poll(() => unit(receiver, (u) => u.hook.queuedBytes), { timeout: 60_000 }).toBeGreaterThanOrEqual(HIGH);
  let last = -1;
  let stable = 0;
  const deadline = Date.now() + 30_000;
  while (stable < 8 && Date.now() < deadline) {
    const wire = await unit(sender, (u) => u.hook.files[0]?.wireBytes ?? 0);
    stable = wire === last ? stable + 1 : 0;
    last = wire;
    await sender.waitForTimeout(250);
  }
  expect(stable, 'sender wire bytes froze for 2 s').toBeGreaterThanOrEqual(8);
  expect(last).toBeGreaterThan(0);
  // well short of the whole file, which an unbounded receiver would have taken
  expect(last).toBeLessThan(SIZE / 2);
  const queued = await unit(receiver, (u) => u.hook.queuedBytes);
  expect(queued).toBeLessThan(3 * HIGH);
  // and what is on disk is staged, never the final name
  expect(await unitDirNames(receiver, 'picked')).toEqual(['big.bin.fjpart']);

  // the disk frees: the queue drains, the sender goes on, the file verifies
  await unit(receiver, (u) => u.open());
  await expect.poll(() => unit(receiver, (u) => u.hook.files[0]?.verified), { timeout: 180_000 }).toBe(true);
  await expect.poll(() => unit(receiver, (u) => u.hook.queuedBytes), { timeout: 30_000 }).toBe(0);
  expect(await unitDirNames(receiver, 'picked')).toEqual(['big.bin']);
  expect(await unitSha(receiver, 'picked/big.bin')).toBe(sha);
  await expect.poll(() => unit(sender, (u) => u.hook.state), { timeout: 60_000 }).toBe('done');
});

test('a flow-paused link that drops resumes: the re-paired sender is not left paused', async ({ browser }) => {
  const { page: sender, sha } = await stagedSender(browser);
  let receiver = await gatedReceiver(browser);
  const blob1 = await unit(sender, (u) => u.blobOut.at(-1) ?? '');
  const passphrase = await unit(sender, (u) => u.hook.passphrase);
  await unit(sender, async (u, blob) => u.jaunt.process(blob, ''), await unitJoin(receiver, blob1, passphrase));
  await expect.poll(() => unit(receiver, (u) => u.hook.queuedBytes), { timeout: 60_000 }).toBeGreaterThanOrEqual(HIGH);
  await receiver.waitForTimeout(1000);

  // the receiver page dies while the sender is paused; both re-pair
  await receiver.reload();
  await waitUnitReady(receiver);
  await unit(receiver, async (u) => {
    await u.pick('picked');
    u.open(); // the reloaded page gates its writes again: let them through
  });
  await unit(sender, (u) => u.jaunt.restart());
  const blobOut = await unitJoin(receiver, await unit(sender, (u) => u.blobOut.at(-1) ?? ''), passphrase);
  await unit(sender, async (u, blob) => u.jaunt.process(blob, ''), blobOut);
  await expect.poll(() => unit(receiver, (u) => u.hook.files[0]?.verified), { timeout: 180_000 }).toBe(true);
  expect(await unitDirNames(receiver, 'picked')).toEqual(['big.bin']);
  expect(await unitSha(receiver, 'picked/big.bin')).toBe(sha);
});
