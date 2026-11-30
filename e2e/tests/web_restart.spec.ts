// "Pair with a different receiver" after a share already delivered
// everything: a resume has nothing left to send, so restart() must open a
// *fresh* session on the same passphrase (same code/room, new sid) and the
// new receiver must get the whole case.
import { test, expect } from '@playwright/test';
import { openUnit, unit, unitJoin } from './unit';

const MiB = 1 << 20;

test('restart after a completed share pairs a fresh receiver and re-sends everything', async ({ browser }) => {
  const sender = await (await browser.newContext()).newPage();
  await openUnit(sender);
  const { sha } = await unit(sender, async (u, spec) => u.sendFile(spec), {
    name: 'case.bin',
    size: 2 * MiB + 17,
    seed: 0x51ee7,
  });

  // first receiver: complete, then gone without BYE
  const r1 = await (await browser.newContext()).newPage();
  await openUnit(r1);
  const blob1 = await unit(sender, (u) => u.blobOut.at(-1) ?? '');
  const pass = await unit(sender, (u) => u.hook.passphrase);
  const blob2 = await unitJoin(r1, blob1, pass);
  await unit(sender, async (u, b) => u.jaunt.process(b, ''), blob2);
  await expect.poll(() => unit(r1, (u) => u.hook.files[0]?.verified), { timeout: 120_000 }).toBe(true);
  await expect.poll(() => unit(sender, (u) => u.hook.state), { timeout: 60_000 }).toBe('done');
  await expect.poll(() => unit(sender, (u) => u.hook.files[0]?.verified), { timeout: 60_000 }).toBe(true);
  const sid1 = await unit(sender, (u) => u.hook.sid);
  await r1.close();

  // the restart: same passphrase, new session
  await unit(sender, (u) => u.jaunt.restart());
  await expect.poll(() => unit(sender, (u) => u.hook.blob1), { timeout: 60_000 }).not.toBe(blob1);
  const blob1b = await unit(sender, (u) => u.hook.blob1);
  expect(await unit(sender, (u) => u.hook.passphrase)).toBe(pass);
  expect(await unit(sender, (u) => u.hook.sid)).not.toBe(sid1);

  // a receiver that never saw this session: gets the bytes, not an empty resume
  const r2 = await (await browser.newContext()).newPage();
  await openUnit(r2);
  const blobOut2 = await unitJoin(r2, blob1b, pass);
  await unit(sender, async (u, b) => u.jaunt.process(b, ''), blobOut2);
  await expect.poll(() => unit(r2, (u) => u.hook.files[0]?.verified), { timeout: 120_000 }).toBe(true);
  const got = await unit(r2, (u) => u.hook.files[0]);
  expect(got.sha256).toBe(sha);
  expect(got.resumedChunks ?? 0).toBe(0);
  await expect.poll(() => unit(sender, (u) => u.hook.state), { timeout: 60_000 }).toBe('done');
});
